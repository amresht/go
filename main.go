package main

import (
	"database/sql"
	"log"
	"net/http"
	"os"

	"mymodule/api"
	"mymodule/db"

	"github.com/aws/aws-lambda-go/lambda"
	"github.com/awslabs/aws-lambda-go-api-proxy/httpadapter"
	_ "github.com/go-sql-driver/mysql"
)

func main() {
	dsn := os.Getenv("DB_DSN")
	if dsn == "" {
		dsn = "user:password@tcp(localhost:3306)/scripts_db?parseTime=true"
	}
	
	database, err := sql.Open("mysql", dsn)
	if err != nil {
		log.Fatalf("Failed to connect to database: %v", err)
	}
	
	if err := db.InitSchema(database); err != nil {
		log.Printf("Failed to init schema: %v", err)
	}

	handler := api.NewHandler(database)
	
	if os.Getenv("AWS_LAMBDA_FUNCTION_NAME") != "" {
		adapter := httpadapter.New(handler)
		lambda.Start(adapter.ProxyWithContext)
	} else {
		port := os.Getenv("PORT")
		if port == "" {
			port = "8080"
		}
		log.Printf("Starting server on port %s", port)
		log.Fatal(http.ListenAndServe(":"+port, handler))
	}
}
