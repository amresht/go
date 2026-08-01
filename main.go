package main

import (
	"fmt"
	"log"
	"net/http"

	"mymodule/auth"
	"mymodule/loadJSON"
)

func healthHandler(w http.ResponseWriter, r *http.Request) {
	identity, ok := auth.GetIdentity(r.Context())
	if !ok {
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}

	w.WriteHeader(http.StatusOK)
	fmt.Fprintf(w, "Health data accessed by %s", identity.Subject)
}

func main() {
	// Load config using the existing JSON configuration framework
	cfg := loadJSON.MyLoadJSON()

	// Initialize the authentication middleware
	authMiddleware, err := auth.NewMiddleware(auth.Config{
		IssuerURL:    cfg.AuthProvider.IssuerURL,
		JWKSEndpoint: cfg.AuthProvider.JWKSEndpoint,
		CacheTTL:     cfg.AuthProvider.CacheTTL,
	})
	if err != nil {
		log.Fatalf("failed to initialize auth middleware: %v", err)
	}

	mux := http.NewServeMux()

	// Secure endpoint with the read-health scope
	secureHandler := authMiddleware.RequireAuth([]string{"read-health"})(http.HandlerFunc(healthHandler))
	mux.Handle("/health", secureHandler)

	log.Println("Server starting on :8080...")
	if err := http.ListenAndServe(":8080", mux); err != nil {
		log.Fatalf("server failed: %v", err)
	}
}
