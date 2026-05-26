package auth

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v4"
)

func generateKeys(t *testing.T) (*rsa.PrivateKey, string) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("failed to generate private key: %v", err)
	}

	publicKeyBytes, err := x509.MarshalPKIXPublicKey(&privateKey.PublicKey)
	if err != nil {
		t.Fatalf("failed to marshal public key: %v", err)
	}

	publicKeyPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: publicKeyBytes,
	})

	return privateKey, string(publicKeyPEM)
}

func createToken(privateKey *rsa.PrivateKey, claims *Claims) (string, error) {
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	return token.SignedString(privateKey)
}

func TestMiddleware(t *testing.T) {
	privateKey, publicKeyPEM := generateKeys(t)

	cfg := Config{
		IssuerURL: "https://auth.mydomain.com",
		PublicKey: publicKeyPEM,
	}

	m, err := NewMiddleware(cfg)
	if err != nil {
		t.Fatalf("failed to create middleware: %v", err)
	}

	// Create a dummy handler to test successful requests
	targetHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, ok := GetIdentity(r.Context())
		if !ok {
			t.Fatal("identity not found in context")
		}
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(id.Subject))
	})

	testCases := []struct {
		name           string
		requiredScopes []string
		setupRequest   func() *http.Request
		expectedStatus int
		expectedBody   string
	}{
		{
			name:           "missing authorization header",
			requiredScopes: []string{"read-health"},
			setupRequest: func() *http.Request {
				return httptest.NewRequest(http.MethodGet, "/", nil)
			},
			expectedStatus: http.StatusUnauthorized,
			expectedBody:   "missing authorization header",
		},
		{
			name:           "invalid authorization header format",
			requiredScopes: []string{"read-health"},
			setupRequest: func() *http.Request {
				req := httptest.NewRequest(http.MethodGet, "/", nil)
				req.Header.Set("Authorization", "InvalidFormat")
				return req
			},
			expectedStatus: http.StatusUnauthorized,
			expectedBody:   "invalid authorization header format",
		},
		{
			name:           "expired token",
			requiredScopes: []string{"read-health"},
			setupRequest: func() *http.Request {
				claims := &Claims{
					Scope: "read-health",
					RegisteredClaims: jwt.RegisteredClaims{
						ExpiresAt: jwt.NewNumericDate(time.Now().Add(-1 * time.Hour)),
						Issuer:    "https://auth.mydomain.com",
						Subject:   "user123",
					},
				}
				token, _ := createToken(privateKey, claims)
				req := httptest.NewRequest(http.MethodGet, "/", nil)
				req.Header.Set("Authorization", "Bearer "+token)
				return req
			},
			expectedStatus: http.StatusUnauthorized,
			expectedBody:   "token is expired",
		},
		{
			name:           "invalid issuer",
			requiredScopes: []string{"read-health"},
			setupRequest: func() *http.Request {
				claims := &Claims{
					Scope: "read-health",
					RegisteredClaims: jwt.RegisteredClaims{
						ExpiresAt: jwt.NewNumericDate(time.Now().Add(1 * time.Hour)),
						Issuer:    "https://wrong.issuer.com",
						Subject:   "user123",
					},
				}
				token, _ := createToken(privateKey, claims)
				req := httptest.NewRequest(http.MethodGet, "/", nil)
				req.Header.Set("Authorization", "Bearer "+token)
				return req
			},
			expectedStatus: http.StatusUnauthorized,
			expectedBody:   "invalid issuer",
		},
		{
			name:           "missing scope",
			requiredScopes: []string{"read-health"},
			setupRequest: func() *http.Request {
				claims := &Claims{
					Scope: "read-only-aggregate", // missing read-health
					RegisteredClaims: jwt.RegisteredClaims{
						ExpiresAt: jwt.NewNumericDate(time.Now().Add(1 * time.Hour)),
						Issuer:    "https://auth.mydomain.com",
						Subject:   "user123",
					},
				}
				token, _ := createToken(privateKey, claims)
				req := httptest.NewRequest(http.MethodGet, "/", nil)
				req.Header.Set("Authorization", "Bearer "+token)
				return req
			},
			expectedStatus: http.StatusForbidden,
			expectedBody:   "insufficient permissions",
		},
		{
			name:           "successful auth and authorization",
			requiredScopes: []string{"read-health"},
			setupRequest: func() *http.Request {
				claims := &Claims{
					Scope: "read-health read-only-aggregate",
					RegisteredClaims: jwt.RegisteredClaims{
						ExpiresAt: jwt.NewNumericDate(time.Now().Add(1 * time.Hour)),
						Issuer:    "https://auth.mydomain.com",
						Subject:   "user123",
					},
				}
				token, _ := createToken(privateKey, claims)
				req := httptest.NewRequest(http.MethodGet, "/", nil)
				req.Header.Set("Authorization", "Bearer "+token)
				return req
			},
			expectedStatus: http.StatusOK,
			expectedBody:   "user123", // the dummy handler writes the subject
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			handler := m.RequireAuth(tc.requiredScopes)(targetHandler)
			req := tc.setupRequest()
			rr := httptest.NewRecorder()

			handler.ServeHTTP(rr, req)

			if status := rr.Code; status != tc.expectedStatus {
				t.Errorf("expected status %v, got %v", tc.expectedStatus, status)
			}

			if tc.expectedStatus != http.StatusOK {
				var resp ErrorResponse
				if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
					t.Fatalf("failed to decode error response: %v", err)
				}
				if resp.Message != tc.expectedBody {
					t.Errorf("expected error message %q, got %q", tc.expectedBody, resp.Message)
				}
			} else {
				if rr.Body.String() != tc.expectedBody {
					t.Errorf("expected body %q, got %q", tc.expectedBody, rr.Body.String())
				}
			}
		})
	}
}
