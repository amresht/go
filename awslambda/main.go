package main

import (
	"context"
	"log"

	"github.com/aws/aws-lambda-go/lambda"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
)

var invokeCount int
var myObjects []types.Object

type S3API interface {
	ListObjectsV2(ctx context.Context, params *s3.ListObjectsV2Input, optFns ...func(*s3.Options)) (*s3.ListObjectsV2Output, error)
}

func initS3Client(ctx context.Context) S3API {
	cfg, err := config.LoadDefaultConfig(ctx)
	if err != nil {
		log.Fatalf("Unable to load SDK config: %v", err)
	}
	return s3.NewFromConfig(cfg)
}

func loadObjects(ctx context.Context, svc S3API) {
	bucketName := "examplebucket"
	input := &s3.ListObjectsV2Input{
		Bucket: &bucketName,
	}

	result, err := svc.ListObjectsV2(ctx, input)
	if err != nil {
		log.Fatalf("Failed to list objects: %v", err)
	}
	myObjects = result.Contents
}

func LambdaHandler(ctx context.Context) (int, error) {
	invokeCount++
	for i, obj := range myObjects {
		var key string
		if obj.Key != nil {
			key = *obj.Key
		}
		var size int64
		if obj.Size != nil {
			size = *obj.Size
		}
		log.Printf("object[%d] size: %d key: %s", i, size, key)
	}
	return invokeCount, nil
}

func main() {
	ctx := context.TODO()
	svc := initS3Client(ctx)
	loadObjects(ctx, svc)
	lambda.Start(LambdaHandler)
}
