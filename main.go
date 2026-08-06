package main

import (
	"fmt"
	"log"
	"net/http"
	"os"

	"mymodule/identity"
)

func main() {
	// 1. Determine DB path / mode
	dbPath := os.Getenv("IDENTITY_DB_PATH")

	var db *identity.DB
	var err error

	if dbPath == ":memory:" {
		log.Printf("Initializing in-memory SQLite database for testing...")
		db, err = identity.InitDB(dbPath)
	} else {
		log.Printf("Initializing production MariaDB database connection...")
		db, err = identity.InitDB("")
	}
	if err != nil {
		log.Fatalf("Failed to initialize database: %v", err)
	}
	defer db.Close()

	// 2. Initialize Identity server
	server := identity.NewServer(db)

	// 3. Register HTTP handlers for all identity/authentication pathways
	mux := http.NewServeMux()

	// Public routes
	mux.HandleFunc("/api/register", server.RegisterHandler)
	mux.HandleFunc("/api/login", server.LoginHandler)
	mux.HandleFunc("/api/login/mfa", server.LoginMFAHandler)

	// Authenticated routes
	mux.HandleFunc("/api/mfa/setup", server.AuthMiddleware(server.MFASetupHandler))
	mux.HandleFunc("/api/mfa/verify", server.AuthMiddleware(server.MFAVerifyHandler))
	mux.HandleFunc("/api/sessions", server.AuthMiddleware(server.GetSessionsHandler))
	mux.HandleFunc("/api/sessions/revoke", server.AuthMiddleware(server.RevokeSessionHandler))
	mux.HandleFunc("/api/logout", server.AuthMiddleware(server.LogoutHandler))

	// Health check route
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"healthy","service":"identity-microservice"}`))
	})

	// 4. Configure port
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}

	address := fmt.Sprintf(":%s", port)
	log.Printf("Starting independent Decoupled Identity Service on address %s...", address)

	// Start serving traffic
	if err := http.ListenAndServe(address, mux); err != nil {
		log.Fatalf("Microservice failed to start or shut down unexpectedly: %v", err)
	}
}
