package main

import (
	"context"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
)

type MockS3 struct {
	Result *s3.ListObjectsV2Output
	Err    error
}

func (m *MockS3) ListObjectsV2(ctx context.Context, params *s3.ListObjectsV2Input, optFns ...func(*s3.Options)) (*s3.ListObjectsV2Output, error) {
	return m.Result, m.Err
}

func TestLambdaHandler(t *testing.T) {
	key := "test.txt"
	size := int64(123)

	mockSvc := &MockS3{
		Result: &s3.ListObjectsV2Output{
			Contents: []types.Object{
				{
					Key:  &key,
					Size: &size,
				},
			},
		},
	}

	loadObjects(context.TODO(), mockSvc)

	if len(myObjects) != 1 {
		t.Fatalf("Expected 1 object, got %d", len(myObjects))
	}

	res, err := LambdaHandler(context.TODO())
	if err != nil {
		t.Fatalf("Expected no error, got %v", err)
	}
	if res != 1 {
		t.Errorf("Expected invoke count 1, got %d", res)
	}

	// Reset for subsequent tests if any
	invokeCount = 0
	myObjects = nil
}
