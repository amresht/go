package main

import (
	"context"
	"log"
	"net/http"
	"os"

	"mymodule/docs"
	"mymodule/internal/config"
	"mymodule/internal/linkedlist"
	"mymodule/internal/s3client"

	"github.com/gin-gonic/gin"
	swaggerFiles "github.com/swaggo/files"
	ginSwagger "github.com/swaggo/gin-swagger"
)

// @title High-Performance Gin Service API
// @version 1.0
// @description This is a standalone Gin server for decoupled S3 object fetching and configurations.

// @host localhost:8080
// @BasePath /
// @Summary Get application config
// @Description Retrieves the dynamically loaded application configuration
// @Tags config
// @Produce json
// @Success 200 {object} config.MyConfig
// @Router /config [get]
func GetConfigHandler(cfg *config.MyConfig) gin.HandlerFunc {
	return func(c *gin.Context) {
		c.JSON(http.StatusOK, cfg)
	}
}

// @Summary Test Linked List
// @Description Retrieves a sample linked list converted to an array
// @Tags linkedlist
// @Produce json
// @Success 200 {object} map[string]interface{}
// @Router /linkedlist [get]
func GetLinkedListHandler() gin.HandlerFunc {
	return func(c *gin.Context) {
		list := &linkedlist.List{}
		list.Append(10)
		list.Append(20)
		list.Append(30)
		c.JSON(http.StatusOK, gin.H{
			"list": list.ToSlice(),
		})
	}
}

// @Summary List S3 Objects
// @Description Fetches a list of S3 objects from the configured bucket
// @Tags s3
// @Produce json
// @Success 200 {object} map[string]interface{}
// @Failure 500 {object} map[string]interface{}
// @Router /objects [get]
func GetS3ObjectsHandler(s3clientInstance *s3client.Client) gin.HandlerFunc {
	return func(c *gin.Context) {
		if s3clientInstance == nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "S3 client not initialized"})
			return
		}

		objects, count, err := s3clientInstance.ListObjects(c.Request.Context())
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error(), "invokeCount": count})
			return
		}

		// Convert to a JSON-friendly format
		var result []map[string]interface{}
		for _, obj := range objects {
			result = append(result, map[string]interface{}{
				"key":  *obj.Key,
				"size": obj.Size,
			})
		}

		c.JSON(http.StatusOK, gin.H{
			"objects":     result,
			"invokeCount": count,
		})
	}
}

func main() {
	// Initialize docs
	docs.SwaggerInfo.Title = "High-Performance Gin Service API"

	// 1. Load config
	cfg, err := config.LoadConfig("conf.json")
	if err != nil {
		log.Fatalf("Failed to load config: %v", err)
	}

	// 2. Initialize S3 client
	s3clientInstance, err := s3client.New(context.Background(), cfg.BucketName)
	if err != nil {
		log.Printf("Warning: Failed to initialize S3 client: %v", err)
		// Not fatal for the server start up, in case of missing AWS creds, it will just fail on access
	}

	// 3. Set up Gin router
	if cfg.DebugMode == "ON" {
		gin.SetMode(gin.DebugMode)
	} else {
		gin.SetMode(gin.ReleaseMode)
	}

	router := gin.Default()

	router.GET("/swagger/*any", ginSwagger.WrapHandler(swaggerFiles.Handler))

	router.GET("/config", GetConfigHandler(cfg))
	router.GET("/linkedlist", GetLinkedListHandler())
	router.GET("/objects", GetS3ObjectsHandler(s3clientInstance))

	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}

	log.Printf("Starting standalone server on port %s", port)
	if err := router.Run(":" + port); err != nil {
		log.Fatalf("Failed to start server: %v", err)
	}
}
