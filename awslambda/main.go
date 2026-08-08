package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"sync"

	"github.com/aws/aws-lambda-go/events"
	"github.com/aws/aws-lambda-go/lambda"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
)

// S3ClientAPI defines the interface for S3 interactions to allow unit testing with mocks.
type S3ClientAPI interface {
	ListObjectsV2(ctx context.Context, params *s3.ListObjectsV2Input, optFns ...func(*s3.Options)) (*s3.ListObjectsV2Output, error)
}

var (
	s3Client         S3ClientAPI
	cachedBucketName string
	cachedObjects    []types.Object
	invokeCount      int
	mu               sync.Mutex
)

func init() {
	log.Println("Cold start: initializing Lambda environment configuration...")

	// Initialize S3 client during cold start
	cfg, err := config.LoadDefaultConfig(context.TODO())
	if err != nil {
		log.Printf("Cold start: warning - unable to load default AWS SDK config: %v", err)
		return
	}
	s3Client = s3.NewFromConfig(cfg)

	// Attempt to connect to the S3 bucket specified by environment during cold start
	bucketName := os.Getenv("S3_BUCKET_NAME")
	if bucketName != "" {
		log.Printf("Cold start: attempting connection to S3 bucket specified in environment: %s", bucketName)
		input := &s3.ListObjectsV2Input{
			Bucket: &bucketName,
		}
		result, err := s3Client.ListObjectsV2(context.TODO(), input)
		if err != nil {
			log.Printf("Cold start: warning - failed to connect to initial bucket %s: %v", bucketName, err)
		} else {
			cachedBucketName = bucketName
			cachedObjects = result.Contents
			log.Printf("Cold start: successfully cached %d objects from %s", len(cachedObjects), bucketName)
		}
	} else {
		log.Println("Cold start: S3_BUCKET_NAME not set in environment during cold start")
	}
}

// LambdaHandler handles incoming API Gateway Proxy requests.
func LambdaHandler(ctx context.Context, request events.APIGatewayProxyRequest) (events.APIGatewayProxyResponse, error) {
	// 1. Restrict execution to users presenting valid federated AWS IAM or Cognito security tokens.
	// No database lookups or application-level token validations occur inside the Lambda handler.
	identity := request.RequestContext.Identity
	isFederated := identity.CognitoIdentityID != "" || identity.UserArn != "" || identity.Caller != ""

	if !isFederated {
		log.Println("API Gateway simulation: Rejecting unauthenticated request (HTTP 401)")
		return events.APIGatewayProxyResponse{
			StatusCode: 401,
			Body:       `{"error":"Unauthorized: Request lacks a valid federated session token"}`,
			Headers: map[string]string{
				"Content-Type": "application/json",
			},
		}, nil
	}

	// 2. Capture the federated caller identity context for auditing purposes.
	log.Printf("[AUDIT] Federated caller context: CognitoIdentityID=%q, UserArn=%q, Caller=%q, AccountID=%q",
		identity.CognitoIdentityID, identity.UserArn, identity.Caller, identity.AccountID)

	// 3. System logs record execution count updates only for requests that pass federated authorization.
	mu.Lock()
	invokeCount++
	currentInvokeCount := invokeCount
	mu.Unlock()
	log.Printf("System execution count updated to: %d", currentInvokeCount)

	// 4. Load the target S3 bucket name dynamically from environment configuration.
	bucketName := os.Getenv("S3_BUCKET_NAME")
	if bucketName == "" {
		log.Println("Error: S3 bucket name configuration is missing (S3_BUCKET_NAME is empty)")
		return events.APIGatewayProxyResponse{
			StatusCode: 500,
			Body:       `{"error":"Internal Server Error: S3 bucket configuration is missing"}`,
			Headers: map[string]string{
				"Content-Type": "application/json",
			},
		}, nil
	}

	mu.Lock()
	defer mu.Unlock()

	// Ensure S3 client is initialized (e.g., if config wasn't fully loaded during cold start or mock is set)
	if s3Client == nil {
		cfg, err := config.LoadDefaultConfig(ctx)
		if err != nil {
			log.Printf("Error: failed to load SDK config on-the-fly: %v", err)
			return events.APIGatewayProxyResponse{
				StatusCode: 500,
				Body:       `{"error":"Internal Server Error: Failed to load AWS SDK config"}`,
				Headers:    map[string]string{"Content-Type": "application/json"},
			}, nil
		}
		s3Client = s3.NewFromConfig(cfg)
	}

	// 5. Adapt to dynamic configuration changes without causing performance degradation during warm invocations.
	if cachedBucketName != bucketName || cachedObjects == nil {
		log.Printf("Warm cache miss / config change: retrieving metadata from S3 bucket %s", bucketName)
		input := &s3.ListObjectsV2Input{
			Bucket: &bucketName,
		}
		result, err := s3Client.ListObjectsV2(ctx, input)
		if err != nil {
			log.Printf("Error: failed to list S3 objects for bucket %s: %v", bucketName, err)
			return events.APIGatewayProxyResponse{
				StatusCode: 502,
				Body:       fmt.Sprintf(`{"error":"Bad Gateway: Failed to retrieve bucket metadata: %v"}`, err),
				Headers:    map[string]string{"Content-Type": "application/json"},
			}, nil
		}
		cachedBucketName = bucketName
		cachedObjects = result.Contents
		log.Printf("Warm cache updated successfully with %d objects for bucket %s", len(cachedObjects), bucketName)
	} else {
		log.Printf("Serving metadata from warm cache for S3 bucket: %s", bucketName)
	}

	// 6. Log the S3 object metadata for authorized requests.
	for i, obj := range cachedObjects {
		keyStr := ""
		if obj.Key != nil {
			keyStr = *obj.Key
		}
		var sizeVal int64
		if obj.Size != nil {
			sizeVal = *obj.Size
		}
		log.Printf("[METADATA] object[%d] size: %d key: %s", i, sizeVal, keyStr)
	}

	return events.APIGatewayProxyResponse{
		StatusCode: 200,
		Body:       fmt.Sprintf(`{"status":"success","invokeCount":%d,"objectsCount":%d}`, currentInvokeCount, len(cachedObjects)),
		Headers: map[string]string{
			"Content-Type": "application/json",
		},
	}, nil
}

func main() {
	lambda.Start(LambdaHandler)
}
