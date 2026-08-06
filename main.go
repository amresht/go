package main

import (
	"fmt"
	"log"
	"net/http"
	"os"

	"mymodule/identity"
)

func main() {
	// 1. Determine DB path (default: identity.db)
	dbPath := os.Getenv("IDENTITY_DB_PATH")
	if dbPath == "" {
		dbPath = "identity.db"
	}

	log.Printf("Initializing isolated identity database at: %s", dbPath)
	db, err := identity.InitDB(dbPath)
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
	mux.HandleFunc("/api/password-reset/request", server.PasswordResetRequestHandler)
	mux.HandleFunc("/api/password-reset/complete", server.PasswordResetCompleteHandler)

	// Authenticated routes
	mux.HandleFunc("/api/mfa/setup", server.AuthMiddleware(server.MFASetupHandler))
	mux.HandleFunc("/api/mfa/verify", server.AuthMiddleware(server.MFAVerifyHandler))
	mux.HandleFunc("/api/sessions", server.AuthMiddleware(server.GetSessionsHandler))
	mux.HandleFunc("/api/sessions/revoke", server.AuthMiddleware(server.RevokeSessionHandler))
	mux.HandleFunc("/api/logout", server.AuthMiddleware(server.LogoutHandler))
	mux.HandleFunc("/api/session/validate", server.AuthMiddleware(server.SessionValidateHandler))
	mux.HandleFunc("/api/session/refresh", server.AuthMiddleware(server.SessionRefreshHandler))
	mux.HandleFunc("/api/audit-logs", server.AuthMiddleware(server.GetAuditLogsHandler))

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
