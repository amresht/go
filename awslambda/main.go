package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"os"

	"github.com/aws/aws-lambda-go/lambda"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	_ "github.com/go-sql-driver/mysql"
)

type MySQLDBConn struct {
	DbUsername  string `json:"DB_USERNAME"`
	DbPassword  string `json:"DB_PASSWORD"`
	DbTimeout   string `json:"DB_TIMEOUT"`
	DbFqdn      string `json:"DB_SERVER_FQDN"`
	DbIpAddress string `json:"DB_SERVER_IP"`
}

type CloudProvider struct {
	IsValid       string        `json:"VALID"`
	Name          string        `json:"NAME"`
	StartTime     int           `json:"START_TIME"`
	EndTime       int           `json:"END_TIME"`
	ResourceGroup string        `json:"RESOURCE_GROUP"`
	Machine       MachineConfig `json:"MACHINE_CONFIG"`
}

type MachineConfig struct {
	CloudAPIBin  string `json:"CLOUD_API_BIN"`
	InstanceTyep string `json:"INSTANCE_TYPE"`
	Country      string `json:"COUNTRY"`
	Region       string `json:"REGION"`
}

type MyConfig struct {
	AppLogPath     string          `json:"APP_LOGPATH"`
	ErrLogPath     string          `json:"ERR_LOGPATH"`
	DebugMode      string          `json:"DEBUG_MODE"`
	EnvTag         string          `json:"ENV_TAG"`
	DBConn         MySQLDBConn     `json:"DATABASE"`
	CloudProviders []CloudProvider `json:"CLOUD_PROVIDERS"`
	Consumers      []string        `json:"CONSUMERS"`
}

var (
	InfoLogger    *log.Logger
	WarningLogger *log.Logger
	DebugLogger   *log.Logger
	ErrorLogger   *log.Logger
	FatalLogger   *log.Logger

	db        *sql.DB
	myObjects []types.Object
)

func init() {
	// Initialize loggers using a platform-agnostic path
	file, err := os.OpenFile("App.log", os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0666)
	if err != nil {
		log.Fatalf("Could not open log file: %v", err)
	}

	InfoLogger = log.New(file, "INFO:", log.Ldate|log.Ltime|log.Lshortfile)
	DebugLogger = log.New(file, "DEBUG:", log.Ldate|log.Ltime|log.Lshortfile)
	WarningLogger = log.New(file, "WARN:", log.Ldate|log.Ltime|log.Lshortfile)
	ErrorLogger = log.New(file, "ERROR:", log.Ldate|log.Ltime|log.Lshortfile)
	FatalLogger = log.New(file, "FATAL:", log.Ldate|log.Ltime|log.Lshortfile)

	// Load Configuration
	appConfig := MyLoadJSON()

	// Initialize Database Connection
	dsn := fmt.Sprintf("%s:%s@tcp(%s)/", appConfig.DBConn.DbUsername, appConfig.DBConn.DbPassword, appConfig.DBConn.DbIpAddress)
	db, err = sql.Open("mysql", dsn)
	if err != nil {
		FatalLogger.Fatalf("Failed to open database: %v", err)
	}

	// Ping database to ensure connection is established during initialization
	if err = db.Ping(); err != nil {
		FatalLogger.Fatalf("Safe-halt: Failed to connect to database during initialization: %v", err)
	}

	// Setup database schema if needed (for demonstration/orchestration purposes)
	setupDatabase()

	// Initialize S3 logic (from original system)
	cfg, err := config.LoadDefaultConfig(context.TODO())
	if err == nil {
		svc := s3.NewFromConfig(cfg)
		bucketName := "examplebucket"
		input := &s3.ListObjectsV2Input{
			Bucket: &bucketName,
		}
		// List objects in the bucket (we ignore error if not in AWS environment to not fail DB orchestrator)
		result, err := svc.ListObjectsV2(context.TODO(), input)
		if err == nil {
			myObjects = result.Contents
		}
	}
}

func setupDatabase() {
	_, err := db.Exec("CREATE DATABASE IF NOT EXISTS orchestrator;")
	if err != nil {
		FatalLogger.Fatalf("Failed to create database: %v", err)
	}

	_, err = db.Exec("USE orchestrator;")
	if err != nil {
		FatalLogger.Fatalf("Failed to select database: %v", err)
	}

	createTableQuery := `
	CREATE TABLE IF NOT EXISTS script_executions (
		id INT AUTO_INCREMENT PRIMARY KEY,
		script_name VARCHAR(255) NOT NULL UNIQUE,
		execution_count INT NOT NULL DEFAULT 0
	);`
	_, err = db.Exec(createTableQuery)
	if err != nil {
		FatalLogger.Fatalf("Failed to create table: %v", err)
	}
}

func MyLoadJSON() MyConfig {
	InfoLogger.Println("Starting to load JSON.....")

	paths := []string{"conf.json", "loadJSON/conf.json", "/app/loadJSON/conf.json"}
	var jsonFile *os.File
	var err error

	for _, path := range paths {
		jsonFile, err = os.Open(path)
		if err == nil {
			break
		}
	}

	if err != nil {
		FatalLogger.Fatalf("Could not open json file in any known location: %v", err)
	}
	defer jsonFile.Close()

	InfoLogger.Println("JSON file opened successfully.....")

	byteValue, err := io.ReadAll(jsonFile)
	if err != nil {
		FatalLogger.Fatalf("Could not read JSON, file possibly corrupt: %v", err)
	}

	var VarConfig MyConfig
	err = json.Unmarshal(byteValue, &VarConfig)
	if err != nil {
		FatalLogger.Fatalf("JSON unmarshal error: %v", err)
	}

	InfoLogger.Println("JSON config loaded successfully.....")
	return VarConfig
}

func LambdaHandler(ctx context.Context) (int, error) {
	scriptName := "s3_list_script"

	// Atomically update script execution count
	updateQuery := `
		INSERT INTO script_executions (script_name, execution_count) 
		VALUES (?, 1) 
		ON DUPLICATE KEY UPDATE execution_count = execution_count + 1;
	`
	_, err := db.Exec(updateQuery, scriptName)
	if err != nil {
		ErrorLogger.Printf("Failed to update execution count: %v", err)
		return 0, err
	}

	// Retrieve the updated count
	var invokeCount int
	err = db.QueryRow("SELECT execution_count FROM script_executions WHERE script_name = ?", scriptName).Scan(&invokeCount)
	if err != nil {
		ErrorLogger.Printf("Failed to read execution count: %v", err)
		return 0, err
	}

	InfoLogger.Printf("Script %s executed. Total count: %d", scriptName, invokeCount)

	// Original script logic
	for i, obj := range myObjects {
		log.Printf("object[%d] size: %d key: %s", i, obj.Size, *obj.Key)
	}

	return invokeCount, nil
}

func main() {
	lambda.Start(LambdaHandler)
}
