package main

import (
	"context"
	"fmt"
	"log"
	"sync"
	"sync/atomic"

	"github.com/aws/aws-lambda-go/lambda"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
)

var (
	invokeCount atomic.Int64
	myObjects   []types.Object
	svc         *s3.Client
	mu          sync.Mutex
)

func initialize(ctx context.Context) error {
	mu.Lock()
	defer mu.Unlock()

	if svc != nil {
		return nil
	}

	// Load the SDK configuration
	cfg, err := config.LoadDefaultConfig(ctx)
	if err != nil {
		return fmt.Errorf("unable to load SDK config: %w", err)
	}

	// Initialize an S3 client
	svc = s3.NewFromConfig(cfg)

	// List objects in the bucket
	input := &s3.ListObjectsV2Input{
		Bucket: aws.String("examplebucket"),
	}

	// List objects in the bucket
	result, err := svc.ListObjectsV2(ctx, input)
	if err != nil {
		svc = nil // Reset so we can try again
		return fmt.Errorf("failed to list objects: %w", err)
	}
	myObjects = result.Contents
	return nil
}

func LambdaHandler(ctx context.Context) (int, error) {
	if err := initialize(ctx); err != nil {
		return 0, err
	}

	count := invokeCount.Add(1)
	for i, obj := range myObjects {
		log.Printf("object[%d] size: %d key: %s", i, obj.Size, aws.ToString(obj.Key))
	}
	return int(count), nil
}

func main() {
	lambda.Start(LambdaHandler)
}
