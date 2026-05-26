package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"os"
	"strings"

	"github.com/aws/aws-lambda-go/lambda"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
)

var invokeCount int
var myObjects []types.Object
var validAPIKeys map[string]bool
var isS3Loaded bool

func init() {
	loadConfig()
}

func loadConfig() {
	validAPIKeys = make(map[string]bool)
	file, err := os.Open("conf.json")
	if err != nil {
		log.Printf("Could not open conf.json: %v", err)
		return
	}
	defer file.Close()

	bytes, err := io.ReadAll(file)
	if err != nil {
		log.Printf("Could not read conf.json: %v", err)
		return
	}

	var conf map[string]interface{}
	if err := json.Unmarshal(bytes, &conf); err != nil {
		log.Printf("Could not unmarshal conf.json: %v", err)
		return
	}

	for k, v := range conf {
		upperK := strings.ToUpper(k)
		if upperK == "API_KEYS" || upperK == "APIKEYS" {
			if keys, ok := v.([]interface{}); ok {
				for _, key := range keys {
					if strKey, ok := key.(string); ok {
						validAPIKeys[strKey] = true
					}
				}
			}
		}
		if upperK == "API_KEY" || upperK == "APIKEY" {
			if strKey, ok := v.(string); ok {
				validAPIKeys[strKey] = true
			}
		}
	}
}

func loadS3Data() error {
	cfg, err := config.LoadDefaultConfig(context.TODO())
	if err != nil {
		return err
	}

	svc := s3.NewFromConfig(cfg)
	bucketName := "examplebucket"
	input := &s3.ListObjectsV2Input{
		Bucket: &bucketName,
	}

	result, err := svc.ListObjectsV2(context.TODO(), input)
	if err != nil {
		return err
	}
	myObjects = result.Contents
	return nil
}

func getAPIKey(event map[string]interface{}) string {
	// Check body if it's an API Gateway proxy event
	if bodyStr, ok := event["body"].(string); ok {
		var bodyMap map[string]interface{}
		if err := json.Unmarshal([]byte(bodyStr), &bodyMap); err == nil {
			for k, v := range bodyMap {
				lowerK := strings.ToLower(k)
				if lowerK == "apikey" || lowerK == "api_key" || lowerK == "key" {
					if s, ok := v.(string); ok {
						return s
					}
				}
			}
		}
	}

	// Check top-level event keys (payload)
	for k, v := range event {
		lowerK := strings.ToLower(k)
		if lowerK == "apikey" || lowerK == "api_key" || lowerK == "key" {
			if s, ok := v.(string); ok {
				return s
			}
		}
	}

	// Check headers if it's an API Gateway event
	if headers, ok := event["headers"].(map[string]interface{}); ok {
		for k, v := range headers {
			lowerK := strings.ToLower(k)
			if lowerK == "x-api-key" || lowerK == "apikey" || lowerK == "api_key" || lowerK == "authorization" {
				if s, ok := v.(string); ok {
					return s
				}
			}
		}
	}

	return ""
}

func LambdaHandler(ctx context.Context, event map[string]interface{}) (int, error) {
	apiKey := getAPIKey(event)
	if apiKey == "" {
		return 0, errors.New("Unauthorized")
	}

	if !validAPIKeys[apiKey] {
		return 0, errors.New("Unauthorized")
	}

	if !isS3Loaded {
		err := loadS3Data()
		if err != nil {
			log.Printf("Failed to load S3 data: %v", err)
			return 0, err
		}
		isS3Loaded = true
	}

	invokeCount++
	for i, obj := range myObjects {
		log.Printf("object[%d] size: %d key: %s", i, obj.Size, *obj.Key)
	}
	return invokeCount, nil
}

func main() {
	lambda.Start(LambdaHandler)
}
