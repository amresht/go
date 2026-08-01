package auth

import (
	"context"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v4"
)

// Config represents the authentication provider configuration
type Config struct {
	IssuerURL    string `json:"ISSUER_URL"`
	JWKSEndpoint string `json:"JWKS_ENDPOINT"`
	CacheTTL     string `json:"CACHE_TTL"`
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

// JWK represents a JSON Web Key
type JWK struct {
	Kty string `json:"kty"`
	Use string `json:"use,omitempty"`
	Alg string `json:"alg,omitempty"`
	Kid string `json:"kid"`
	N   string `json:"n"`
	E   string `json:"e"`
}

// JWKS represents a JSON Web Key Set
type JWKS struct {
	Keys []JWK `json:"keys"`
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

// Middleware is the auth middleware container supporting dynamic JWKS discovery and caching
type Middleware struct {
	config      Config
	cache       map[string]*rsa.PublicKey
	cacheTTL    time.Duration
	lastFetched time.Time
	mu          sync.RWMutex
	httpClient  *http.Client
}

// NewMiddleware initializes the auth middleware with configuration
func NewMiddleware(config Config) (*Middleware, error) {
	if config.JWKSEndpoint == "" {
		return nil, errors.New("JWKS endpoint is required")
	}

	ttl := 1 * time.Hour // default TTL
	if config.CacheTTL != "" {
		parsed, err := time.ParseDuration(config.CacheTTL)
		if err == nil {
			ttl = parsed
		}
	}

	m := &Middleware{
		config:     config,
		cache:      make(map[string]*rsa.PublicKey),
		cacheTTL:   ttl,
		httpClient: &http.Client{Timeout: 5 * time.Second},
	}

	return m, nil
}

// parseJWK decodes an RSA public key from JWK format
func parseJWK(jwk JWK) (*rsa.PublicKey, error) {
	if jwk.Kty != "RSA" {
		return nil, fmt.Errorf("unsupported key type: %s", jwk.Kty)
	}

	nBytes, err := base64.RawURLEncoding.DecodeString(jwk.N)
	if err != nil {
		return nil, fmt.Errorf("failed to decode modulus: %w", err)
	}

	eBytes, err := base64.RawURLEncoding.DecodeString(jwk.E)
	if err != nil {
		return nil, fmt.Errorf("failed to decode exponent: %w", err)
	}

	var e int
	for _, b := range eBytes {
		e = (e << 8) | int(b)
	}

	pubKey := &rsa.PublicKey{
		N: new(big.Int).SetBytes(nBytes),
		E: e,
	}

	return pubKey, nil
}

// PublicKeyToJWK converts an RSA public key into standard JWK representation
func PublicKeyToJWK(pubKey *rsa.PublicKey, kid string) JWK {
	nStr := base64.RawURLEncoding.EncodeToString(pubKey.N.Bytes())
	eBytes := big.NewInt(int64(pubKey.E)).Bytes()
	eStr := base64.RawURLEncoding.EncodeToString(eBytes)

	return JWK{
		Kty: "RSA",
		Use: "sig",
		Alg: "RS256",
		Kid: kid,
		N:   nStr,
		E:   eStr,
	}
}

// refreshCacheForce forces a cache refresh, bypassing the cooldown
func (m *Middleware) refreshCacheForce() error {
	m.mu.Lock()
	defer m.mu.Unlock()

	return m.fetchJWKS()
}

// fetchJWKS performs the actual HTTP retrieval of the JWKS
func (m *Middleware) fetchJWKS() error {
	resp, err := m.httpClient.Get(m.config.JWKSEndpoint)
	if err != nil {
		return fmt.Errorf("failed to fetch JWKS: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unexpected status code fetching JWKS: %d", resp.StatusCode)
	}

	var jwks JWKS
	if err := json.NewDecoder(resp.Body).Decode(&jwks); err != nil {
		return fmt.Errorf("failed to decode JWKS response: %w", err)
	}

	newCache := make(map[string]*rsa.PublicKey)
	for _, jwk := range jwks.Keys {
		pubKey, err := parseJWK(jwk)
		if err != nil {
			log.Printf("auth: failed to parse JWK with kid %s: %v", jwk.Kid, err)
			continue
		}
		newCache[jwk.Kid] = pubKey
	}

	m.cache = newCache
	m.lastFetched = time.Now()
	return nil
}

// keyFunc satisfies standard jwt.Keyfunc, using cached keys or performing refresh if needed
func (m *Middleware) keyFunc(token *jwt.Token) (interface{}, error) {
	if _, ok := token.Method.(*jwt.SigningMethodRSA); !ok {
		return nil, fmt.Errorf("unexpected signing method: %v", token.Header["alg"])
	}

	kid, ok := token.Header["kid"].(string)
	if !ok || kid == "" {
		return nil, errors.New("missing kid in token header")
	}

	m.mu.RLock()
	pubKey, exists := m.cache[kid]
	isExpired := time.Since(m.lastFetched) > m.cacheTTL
	m.mu.RUnlock()

	if exists && !isExpired {
		return pubKey, nil
	}

	// Cache miss or expired cache. Try to refresh cache.
	err := m.refreshCacheForce()
	if err != nil {
		// Key retrieval must fail securely (deny access) if JWKS endpoint is unreachable and no valid cached key matches.
		if exists {
			return pubKey, nil
		}
		return nil, fmt.Errorf("failed to fetch JWKS and key not in cache: %w", err)
	}

	m.mu.RLock()
	pubKey, exists = m.cache[kid]
	m.mu.RUnlock()

	if !exists {
		return nil, fmt.Errorf("key %s not found in JWKS after refresh", kid)
	}

	return pubKey, nil
}

// keyFuncNoFetch only looks up keys in the cache, with no networking
func (m *Middleware) keyFuncNoFetch(token *jwt.Token) (interface{}, error) {
	if _, ok := token.Method.(*jwt.SigningMethodRSA); !ok {
		return nil, fmt.Errorf("unexpected signing method: %v", token.Header["alg"])
	}

	kid, ok := token.Header["kid"].(string)
	if !ok || kid == "" {
		return nil, errors.New("missing kid in token header")
	}

	m.mu.RLock()
	pubKey, exists := m.cache[kid]
	m.mu.RUnlock()

	if !exists {
		return nil, fmt.Errorf("key %s not found in cache", kid)
	}

	return pubKey, nil
}

type contextKey string

const IdentityKey contextKey = "identity"

// RequireAuth returns an HTTP middleware that validates the JWT dynamically and enforces scopes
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

			// Try to parse the token using the cached keys/discovery
			token, err := jwt.ParseWithClaims(tokenString, claims, m.keyFunc)

			// If signature is invalid, attempt a forced cache refresh (cache busting) and retry
			if err != nil {
				if ve, ok := err.(*jwt.ValidationError); ok && (ve.Errors&jwt.ValidationErrorSignatureInvalid != 0) {
					log.Println("auth: signature verification failed, performing force cache refresh")
					refreshErr := m.refreshCacheForce()
					if refreshErr == nil {
						// Retry token parsing with the refreshed keys (no networking in keyFuncNoFetch to prevent loop)
						token, err = jwt.ParseWithClaims(tokenString, claims, m.keyFuncNoFetch)
					}
				}
			}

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
