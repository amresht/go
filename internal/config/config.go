package config

import (
	"encoding/json"
	"io"
	"log"
	"os"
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
	InstanceType string `json:"INSTANCE_TYPE"` // Fixed typo from InstanceTyep
	Country      string `json:"COUNTRY"`
	Region       string `json:"REGION"`
}

type MyConfig struct {
	AppLogPath     string          `json:"APP_LOGPATH"`
	ErrLogPath     string          `json:"ERR_LOGPATH"`
	DebugMode      string          `json:"DEBUG_MODE"`
	EnvTag         string          `json:"ENV_TAG"`
	DBConn         MySQLDBConn     `json:"DATABASE"` // It was named DBConn, kept it DBConn
	CloudProviders []CloudProvider `json:"CLOUD_PROVIDERS"`
	Consumers      []string        `json:"CONSUMERS"`
	
	// Added bucket name for S3
	BucketName     string          `json:"-"`
}

var (
	InfoLogger    *log.Logger
	WarningLogger *log.Logger
	DebugLogger   *log.Logger
	ErrorLogger   *log.Logger
	FatalLogger   *log.Logger
)

func init() {
	// Initialize loggers to stdout/stderr instead of hardcoded Windows file path
	InfoLogger = log.New(os.Stdout, "INFO: ", log.Ldate|log.Ltime|log.Lshortfile)
	DebugLogger = log.New(os.Stdout, "DEBUG: ", log.Ldate|log.Ltime|log.Lshortfile)
	WarningLogger = log.New(os.Stdout, "WARN: ", log.Ldate|log.Ltime|log.Lshortfile)
	ErrorLogger = log.New(os.Stderr, "ERROR: ", log.Ldate|log.Ltime|log.Lshortfile)
	FatalLogger = log.New(os.Stderr, "FATAL: ", log.Ldate|log.Ltime|log.Lshortfile)
}

func LoadConfig(filePath string) (*MyConfig, error) {
	InfoLogger.Println("Starting to load JSON.....")

	jsonFile, err := os.Open(filePath)
	if err != nil {
		ErrorLogger.Printf("Could not open json file: %v", err)
		return nil, err
	}
	defer jsonFile.Close()

	byteValue, err := io.ReadAll(jsonFile)
	if err != nil {
		ErrorLogger.Println("Could not read JSON, file possibly corrupt")
		return nil, err
	}

	var varConfig MyConfig
	err = json.Unmarshal(byteValue, &varConfig)
	if err != nil {
		ErrorLogger.Printf("Error unmarshaling json: %v", err)
		return nil, err
	}

	// Override with environment variables
	if dbUser := os.Getenv("DB_USERNAME"); dbUser != "" {
		varConfig.DBConn.DbUsername = dbUser
	}
	if dbPass := os.Getenv("DB_PASSWORD"); dbPass != "" {
		varConfig.DBConn.DbPassword = dbPass
	}
	if dbHost := os.Getenv("DB_SERVER_FQDN"); dbHost != "" {
		varConfig.DBConn.DbFqdn = dbHost
	}

	// S3 Bucket Name
	bucketName := os.Getenv("BUCKET_NAME")
	if bucketName == "" {
		bucketName = "examplebucket" // Default value
	}
	varConfig.BucketName = bucketName

	InfoLogger.Println("JSON config loaded successfully.....")
	return &varConfig, nil
}
