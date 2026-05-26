package auth

import (
	"context"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"

	"github.com/golang-jwt/jwt/v4"
)

// Config represents the authentication provider configuration
type Config struct {
	IssuerURL string `json:"ISSUER_URL"`
	PublicKey string `json:"PUBLIC_KEY"` // PEM formatted RSA public key
}

// Identity holds the user identity retrieved from the token
type Identity struct {
	Subject string
	Scopes  []string
}

// Claims represents our custom JWT claims containing scopes
type Claims struct {
	Scope string `json:"scope"`
	jwt.RegisteredClaims
}

// ErrorResponse represents a standardized machine-readable error
type ErrorResponse struct {
	Error   string `json:"error"`
	Message string `json:"message"`
}

// writeError standardizes the JSON error output
func writeError(w http.ResponseWriter, status int, errStr, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(ErrorResponse{
		Error:   errStr,
		Message: msg,
	})
}

// Middleware is the auth middleware container
type Middleware struct {
	config    Config
	publicKey *rsa.PublicKey
}

// NewMiddleware initializes the auth middleware with configuration
func NewMiddleware(config Config) (*Middleware, error) {
	if config.PublicKey == "" {
		return nil, errors.New("public key is required")
	}

	pubKey, err := jwt.ParseRSAPublicKeyFromPEM([]byte(config.PublicKey))
	if err != nil {
		return nil, fmt.Errorf("failed to parse public key: %w", err)
	}

	return &Middleware{
		config:    config,
		publicKey: pubKey,
	}, nil
}

type contextKey string

const IdentityKey contextKey = "identity"

// RequireAuth returns an HTTP middleware that validates the JWT and requires specific scopes
func (m *Middleware) RequireAuth(requiredScopes []string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			authHeader := r.Header.Get("Authorization")
			if authHeader == "" {
				log.Println("auth: missing authorization header")
				writeError(w, http.StatusUnauthorized, "unauthorized", "missing authorization header")
				return
			}

			parts := strings.SplitN(authHeader, " ", 2)
			if len(parts) != 2 || strings.ToLower(parts[0]) != "bearer" {
				log.Println("auth: invalid authorization header format")
				writeError(w, http.StatusUnauthorized, "unauthorized", "invalid authorization header format")
				return
			}

			tokenString := parts[1]
			claims := &Claims{}

			token, err := jwt.ParseWithClaims(tokenString, claims, func(token *jwt.Token) (interface{}, error) {
				if _, ok := token.Method.(*jwt.SigningMethodRSA); !ok {
					return nil, errors.New("unexpected signing method")
				}
				return m.publicKey, nil
			})

			if err != nil {
				log.Printf("auth: token validation failed: %v\n", err)
				// Check if error is due to expiration
				if ve, ok := err.(*jwt.ValidationError); ok {
					if ve.Errors&jwt.ValidationErrorExpired != 0 {
						writeError(w, http.StatusUnauthorized, "unauthorized", "token is expired")
						return
					}
				}
				writeError(w, http.StatusUnauthorized, "unauthorized", "invalid token")
				return
			}

			if !token.Valid {
				log.Println("auth: invalid token")
				writeError(w, http.StatusUnauthorized, "unauthorized", "invalid token")
				return
			}

			// Validate Issuer if one is configured
			if m.config.IssuerURL != "" {
				if !claims.VerifyIssuer(m.config.IssuerURL, true) {
					log.Println("auth: invalid issuer")
					writeError(w, http.StatusUnauthorized, "unauthorized", "invalid issuer")
					return
				}
			}

			// Validate Scopes (Space-separated in JWT `scope` claim)
			tokenScopes := strings.Fields(claims.Scope)
			hasScope := func(required string) bool {
				for _, s := range tokenScopes {
					if s == required {
						return true
					}
				}
				return false
			}

			for _, required := range requiredScopes {
				if !hasScope(required) {
					log.Printf("auth: insufficient permissions, missing scope: %s\n", required)
					writeError(w, http.StatusForbidden, "forbidden", "insufficient permissions")
					return
				}
			}

			// Token is valid and scopes are satisfied. Inject identity into context.
			identity := Identity{
				Subject: claims.Subject,
				Scopes:  tokenScopes,
			}

			ctx := context.WithValue(r.Context(), IdentityKey, identity)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// GetIdentity is a helper to retrieve the identity securely from the context
func GetIdentity(ctx context.Context) (Identity, bool) {
	id, ok := ctx.Value(IdentityKey).(Identity)
	return id, ok
}
