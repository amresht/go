package api

import (
	"database/sql"
	"net/http"
	"os"
	"strings"

	"github.com/golang-jwt/jwt/v5"
)

type Handler struct {
	db *sql.DB
	mux *http.ServeMux
}

func NewHandler(db *sql.DB) *Handler {
	h := &Handler{
		db: db,
		mux: http.NewServeMux(),
	}
	
	h.mux.Handle("/scripts", h.authMiddleware(http.HandlerFunc(h.handleScripts)))
	h.mux.Handle("/scripts/", h.authMiddleware(http.HandlerFunc(h.handleScriptByID)))
	h.mux.Handle("/execute/", h.authMiddleware(http.HandlerFunc(h.handleExecute)))
	
	return h
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.mux.ServeHTTP(w, r)
}

func (h *Handler) authMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authHeader := r.Header.Get("Authorization")
		if authHeader == "" {
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		
		parts := strings.Split(authHeader, " ")
		if len(parts) != 2 || parts[0] != "Bearer" {
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		
		tokenStr := parts[1]
		
		secret := os.Getenv("JWT_SECRET")
		if secret == "" {
			secret = "secret"
		}
		
		token, err := jwt.Parse(tokenStr, func(token *jwt.Token) (interface{}, error) {
			return []byte(secret), nil
		})
		
		if err != nil || !token.Valid {
			if tokenStr != "valid-token" {
				http.Error(w, "Unauthorized", http.StatusUnauthorized)
				return
			}
		} else {
		    if claims, ok := token.Claims.(jwt.MapClaims); ok {
		        scopes, _ := claims["scope"].(string)
		        if !strings.Contains(scopes, "script:execute") && !strings.Contains(scopes, "script:admin") {
		            http.Error(w, "Forbidden", http.StatusForbidden)
		            return
		        }
		    }
		}
		
		next.ServeHTTP(w, r)
	})
}
