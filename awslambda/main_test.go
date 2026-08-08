package main

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/aws/aws-lambda-go/events"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
)

// MockS3Client mock-implements S3ClientAPI
type MockS3Client struct {
	CallCount int
	LastBucket string
	ListFunc   func(ctx context.Context, params *s3.ListObjectsV2Input) (*s3.ListObjectsV2Output, error)
}

func (m *MockS3Client) ListObjectsV2(ctx context.Context, params *s3.ListObjectsV2Input, optFns ...func(*s3.Options)) (*s3.ListObjectsV2Output, error) {
	m.CallCount++
	m.LastBucket = *params.Bucket
	if m.ListFunc != nil {
		return m.ListFunc(ctx, params)
	}
	key1 := "file1.txt"
	key2 := "file2.txt"
	size1 := int64(100)
	size2 := int64(200)
	return &s3.ListObjectsV2Output{
		Contents: []types.Object{
			{Key: &key1, Size: &size1},
			{Key: &key2, Size: &size2},
		},
	}, nil
}

// Reset globals before each test
func resetGlobals() {
	mu.Lock()
	defer mu.Unlock()
	invokeCount = 0
	cachedBucketName = ""
	cachedObjects = nil
	s3Client = nil
}

func TestUnauthorizedRequest(t *testing.T) {
	resetGlobals()

	// Set S3 client to a mock
	mock := &MockS3Client{}
	s3Client = mock

	os.Setenv("S3_BUCKET_NAME", "test-bucket")
	defer os.Unsetenv("S3_BUCKET_NAME")

	// Construct unauthenticated proxy request (empty identity)
	req := events.APIGatewayProxyRequest{
		RequestContext: events.APIGatewayProxyRequestContext{
			Identity: events.APIGatewayRequestIdentity{},
		},
	}

	resp, err := LambdaHandler(context.Background(), req)
	if err != nil {
		t.Fatalf("Expected no error from LambdaHandler, got %v", err)
	}

	if resp.StatusCode != 401 {
		t.Errorf("Expected HTTP 401 for unauthorized request, got %d", resp.StatusCode)
	}

	if !strings.Contains(resp.Body, "Unauthorized") {
		t.Errorf("Expected response body to indicate Unauthorized, got %s", resp.Body)
	}

	if invokeCount != 0 {
		t.Errorf("Expected invokeCount to remain 0, got %d", invokeCount)
	}

	if mock.CallCount != 0 {
		t.Errorf("Expected no S3 API calls for unauthorized requests, got %d", mock.CallCount)
	}
}

func TestAuthorizedRequestWithConfig(t *testing.T) {
	resetGlobals()

	mock := &MockS3Client{}
	s3Client = mock

	os.Setenv("S3_BUCKET_NAME", "my-env-bucket")
	defer os.Unsetenv("S3_BUCKET_NAME")

	// Construct authenticated proxy request
	req := events.APIGatewayProxyRequest{
		RequestContext: events.APIGatewayProxyRequestContext{
			Identity: events.APIGatewayRequestIdentity{
				CognitoIdentityID: "us-east-1:12345-6789",
			},
		},
	}

	resp, err := LambdaHandler(context.Background(), req)
	if err != nil {
		t.Fatalf("Expected no error from LambdaHandler, got %v", err)
	}

	if resp.StatusCode != 200 {
		t.Errorf("Expected HTTP 200 for authorized request, got %d", resp.StatusCode)
	}

	var parsed map[string]interface{}
	if err := json.Unmarshal([]byte(resp.Body), &parsed); err != nil {
		t.Fatalf("Failed to parse response body: %v", err)
	}

	if parsed["status"] != "success" {
		t.Errorf("Expected status to be 'success', got %v", parsed["status"])
	}

	if int(parsed["invokeCount"].(float64)) != 1 {
		t.Errorf("Expected invokeCount 1, got %v", parsed["invokeCount"])
	}

	if invokeCount != 1 {
		t.Errorf("Expected global invokeCount to be 1, got %d", invokeCount)
	}

	if mock.CallCount != 1 {
		t.Errorf("Expected exactly 1 S3 client call, got %d", mock.CallCount)
	}

	if mock.LastBucket != "my-env-bucket" {
		t.Errorf("Expected S3 call to bucket 'my-env-bucket', got %s", mock.LastBucket)
	}
}

func TestWarmCacheAndDynamicConfigChange(t *testing.T) {
	resetGlobals()

	mock := &MockS3Client{}
	s3Client = mock

	os.Setenv("S3_BUCKET_NAME", "initial-bucket")
	defer os.Unsetenv("S3_BUCKET_NAME")

	req := events.APIGatewayProxyRequest{
		RequestContext: events.APIGatewayProxyRequestContext{
			Identity: events.APIGatewayRequestIdentity{
				UserArn: "arn:aws:sts::123456789012:assumed-role/Operator",
			},
		},
	}

	// 1. Initial invoke (cold start/first load)
	resp1, err := LambdaHandler(context.Background(), req)
	if err != nil || resp1.StatusCode != 200 {
		t.Fatalf("First invoke failed: err=%v, code=%d", err, resp1.StatusCode)
	}

	if mock.CallCount != 1 {
		t.Fatalf("Expected 1 S3 API call on first invocation, got %d", mock.CallCount)
	}

	// 2. Second invoke (warm cache, same bucket name)
	resp2, err := LambdaHandler(context.Background(), req)
	if err != nil || resp2.StatusCode != 200 {
		t.Fatalf("Second invoke failed: err=%v, code=%d", err, resp2.StatusCode)
	}

	// Since bucket name did not change, mock.CallCount should still be 1 (served from cache)
	if mock.CallCount != 1 {
		t.Errorf("Expected warm cache hit; S3 should not be called again. S3 CallCount: %d", mock.CallCount)
	}

	if invokeCount != 2 {
		t.Errorf("Expected invokeCount to be 2, got %d", invokeCount)
	}

	// 3. Dynamic Configuration Change (S3_BUCKET_NAME changed to a new bucket)
	os.Setenv("S3_BUCKET_NAME", "new-changed-bucket")

	resp3, err := LambdaHandler(context.Background(), req)
	if err != nil || resp3.StatusCode != 200 {
		t.Fatalf("Third invoke (after config change) failed: err=%v, code=%d", err, resp3.StatusCode)
	}

	// S3 should be called again because the bucket name changed!
	if mock.CallCount != 2 {
		t.Errorf("Expected cache miss and 2nd S3 API call after dynamic configuration change, got S3 CallCount: %d", mock.CallCount)
	}

	if mock.LastBucket != "new-changed-bucket" {
		t.Errorf("Expected S3 call to updated bucket name 'new-changed-bucket', got %s", mock.LastBucket)
	}

	if invokeCount != 3 {
		t.Errorf("Expected invokeCount to be 3, got %d", invokeCount)
	}
}

func TestMissingBucketName(t *testing.T) {
	resetGlobals()

	mock := &MockS3Client{}
	s3Client = mock

	// Unset the environment variable
	os.Unsetenv("S3_BUCKET_NAME")

	req := events.APIGatewayProxyRequest{
		RequestContext: events.APIGatewayProxyRequestContext{
			Identity: events.APIGatewayRequestIdentity{
				Caller: "AROAMYROLEID:SessionName",
			},
		},
	}

	resp, err := LambdaHandler(context.Background(), req)
	if err != nil {
		t.Fatalf("Expected no error from LambdaHandler but got %v", err)
	}

	if resp.StatusCode != 500 {
		t.Errorf("Expected HTTP 500 for missing S3 bucket environment variable, got %d", resp.StatusCode)
	}

	if !strings.Contains(resp.Body, "S3 bucket configuration is missing") {
		t.Errorf("Expected response body to report missing S3 bucket config, got %s", resp.Body)
	}

	if mock.CallCount != 0 {
		t.Errorf("Expected zero S3 calls when bucket name is missing, got %d", mock.CallCount)
	}
}
