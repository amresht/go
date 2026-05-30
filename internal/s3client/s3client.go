package s3client

import (
	"context"
	"fmt"
	"log"
	"sync"
	"sync/atomic"

	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
)

type Client struct {
	svc        *s3.Client
	bucketName string

	mu        sync.RWMutex
	myObjects []types.Object
	fetched   bool

	invokeCount int64
}

func New(ctx context.Context, bucketName string) (*Client, error) {
	cfg, err := config.LoadDefaultConfig(ctx)
	if err != nil {
		return nil, fmt.Errorf("unable to load SDK config: %w", err)
	}

	svc := s3.NewFromConfig(cfg)
	return &Client{
		svc:        svc,
		bucketName: bucketName,
	}, nil
}

func (c *Client) ListObjects(ctx context.Context) ([]types.Object, int64, error) {
	count := atomic.AddInt64(&c.invokeCount, 1)

	c.mu.RLock()
	if c.fetched {
		objs := c.myObjects
		c.mu.RUnlock()
		return objs, count, nil
	}
	c.mu.RUnlock()

	c.mu.Lock()
	defer c.mu.Unlock()

	// Double check pattern
	if c.fetched {
		return c.myObjects, count, nil
	}

	input := &s3.ListObjectsV2Input{
		Bucket: &c.bucketName,
	}

	result, err := c.svc.ListObjectsV2(ctx, input)
	if err != nil {
		return nil, count, fmt.Errorf("failed to list objects: %w", err)
	}

	for i, obj := range result.Contents {
		log.Printf("object[%d] size: %d key: %s", i, obj.Size, *obj.Key)
	}

	c.myObjects = result.Contents
	c.fetched = true

	return c.myObjects, count, nil
}
