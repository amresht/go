package main
/*
@author				amresht
@description		this is the main module for the Loading JSON text as defined in the conf.json
*/
import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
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
)

func init() {
	InfoLogger = log.New(os.Stdout, "INFO:", log.Ldate|log.Ltime|log.Lshortfile)
	DebugLogger = log.New(os.Stdout, "DEBUG:", log.Ldate|log.Ltime|log.Lshortfile)
	WarningLogger = log.New(os.Stdout, "WARN:", log.Ldate|log.Ltime|log.Lshortfile)
	ErrorLogger = log.New(os.Stdout, "ERROR:", log.Ldate|log.Ltime|log.Lshortfile)
	FatalLogger = log.New(os.Stdout, "FATAL:", log.Ldate|log.Ltime|log.Lshortfile)
}

func overrideWithEnv(prefix string, v reflect.Value) {
	if v.Kind() == reflect.Ptr {
		v = v.Elem()
	}
	t := v.Type()
	for i := 0; i < t.NumField(); i++ {
		field := t.Field(i)
		val := v.Field(i)

		tag := field.Tag.Get("json")
		if tag == "" {
			tag = field.Name
		}

		envKey := tag
		if prefix != "" {
			envKey = prefix + "_" + tag
		}

		if val.Kind() == reflect.Struct {
			overrideWithEnv(envKey, val)
			continue
		}

		if val.Kind() == reflect.Slice {
			if envVal := os.Getenv(envKey); envVal != "" {
				newSlice := reflect.New(val.Type())
				if err := json.Unmarshal([]byte(envVal), newSlice.Interface()); err == nil {
					val.Set(newSlice.Elem())
				}
			}
			continue
		}

		if envVal := os.Getenv(envKey); envVal != "" {
			switch val.Kind() {
			case reflect.String:
				val.SetString(envVal)
			case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
				if parsed, err := strconv.ParseInt(envVal, 10, 64); err == nil {
					val.SetInt(parsed)
				}
			}
		}
	}
}

func setupLoggers(config MyConfig) {
	appLogPath := filepath.FromSlash(config.AppLogPath)
	errLogPath := filepath.FromSlash(config.ErrLogPath)

	os.MkdirAll(filepath.Dir(appLogPath), 0755)
	appFile, err := os.OpenFile(appLogPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0666)
	if err != nil {
		FatalLogger.Println("Failed to open app log file:", err)
	} else {
		InfoLogger.SetOutput(appFile)
		DebugLogger.SetOutput(appFile)
		WarningLogger.SetOutput(appFile)
	}

	errFile := appFile
	if errLogPath != "" && errLogPath != appLogPath {
		os.MkdirAll(filepath.Dir(errLogPath), 0755)
		errFile, err = os.OpenFile(errLogPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0666)
		if err != nil {
			FatalLogger.Println("Failed to open err log file:", err)
			errFile = appFile
		}
	}
	if errFile != nil {
		ErrorLogger.SetOutput(errFile)
		FatalLogger.SetOutput(errFile)
	}
}

func MyLoadJSON() MyConfig {
	InfoLogger.Println("Starting to load JSON.....")

	jsonFile, err := os.Open("conf.json")
	if err != nil {
		fmt.Println(err)
		FatalLogger.Println("Could not open json file")
	} else {
		InfoLogger.Println("JSON file opened successfully.....")
	}

	byteValue, err := io.ReadAll(jsonFile)

	if err != nil {
		fmt.Println("Could not read JSON, file possibly corrupt")
		FatalLogger.Println("Could not read JSON, file possibly corrupt")

	}

	jsonFile.Close()

	var VarConfig MyConfig
	err = json.Unmarshal(byteValue, &VarConfig)
	if err != nil {
		fmt.Println(err)
		FatalLogger.Println(err)
	} else {
		InfoLogger.Println("JSON config loaded successfully.....")
	}

	overrideWithEnv("", reflect.ValueOf(&VarConfig))
	setupLoggers(VarConfig)

	return VarConfig

}
