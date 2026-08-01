package auth

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v4"
)

// mockIdP represents a mock identity provider
type mockIdP struct {
	mu         sync.Mutex
	keys       map[string]*rsa.PrivateKey
	hitCount   int64
	issuerURL  string
	statusCode int
}

func newMockIdP(issuer string) *mockIdP {
	return &mockIdP{
		keys:       make(map[string]*rsa.PrivateKey),
		issuerURL:  issuer,
		statusCode: http.StatusOK,
	}
}

func (m *mockIdP) generateKey(kid string) (*rsa.PrivateKey, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	m.keys[kid] = privateKey
	return privateKey, nil
}

func (m *mockIdP) getPrivateKey(kid string) *rsa.PrivateKey {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.keys[kid]
}

func (m *mockIdP) setStatusCode(code int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.statusCode = code
}

func (m *mockIdP) createToken(kid string, claims *Claims) (string, error) {
	priv := m.getPrivateKey(kid)
	if priv == nil {
		return "", fmt.Errorf("key with kid %s not found", kid)
	}
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	token.Header["kid"] = kid
	return token.SignedString(priv)
}

func (m *mockIdP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	atomic.AddInt64(&m.hitCount, 1)

	m.mu.Lock()
	code := m.statusCode
	m.mu.Unlock()

	if code != http.StatusOK {
		w.WriteHeader(code)
		return
	}

	m.mu.Lock()
	keysList := []JWK{}
	for kid, priv := range m.keys {
		keysList = append(keysList, PublicKeyToJWK(&priv.PublicKey, kid))
	}
	m.mu.Unlock()

	jwks := JWKS{Keys: keysList}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(jwks)
}

func TestDynamicJWKSMiddleware(t *testing.T) {
	// Initialize Mock IdP
	idp := newMockIdP("https://auth.mydomain.com")
	
	// Generate Key 1
	priv1, err := idp.generateKey("key-1")
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}

	// Start local mock server
	server := httptest.NewServer(idp)
	defer server.Close()

	// Initialize Auth Middleware pointing to the mock server's JWKS endpoint
	cfg := Config{
		IssuerURL:    "https://auth.mydomain.com",
		JWKSEndpoint: server.URL,
		CacheTTL:     "5m",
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

	// Setup auth handler
	authHandler := m.RequireAuth([]string{"read-health"})(targetHandler)

	// --- TEST CASE 1: Successful Verification with Dynamic Key retrieval & Caching ---
	claims1 := &Claims{
		Scope: "read-health",
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(1 * time.Hour)),
			Issuer:    "https://auth.mydomain.com",
			Subject:   "user1",
		},
	}
	token1, err := idp.createToken("key-1", claims1)
	if err != nil {
		t.Fatalf("failed to create token: %v", err)
	}

	// Let's reset hit count
	atomic.StoreInt64(&idp.hitCount, 0)

	req1 := httptest.NewRequest(http.MethodGet, "/health", nil)
	req1.Header.Set("Authorization", "Bearer "+token1)
	rr1 := httptest.NewRecorder()

	authHandler.ServeHTTP(rr1, req1)
	if rr1.Code != http.StatusOK {
		t.Errorf("expected status 200, got %v: %s", rr1.Code, rr1.Body.String())
	}

	hits := atomic.LoadInt64(&idp.hitCount)
	if hits != 1 {
		t.Errorf("expected 1 fetch to JWKS endpoint, got %d", hits)
	}

	// Subsequent request within cache TTL should use cache (No network hit)
	req2 := httptest.NewRequest(http.MethodGet, "/health", nil)
	req2.Header.Set("Authorization", "Bearer "+token1)
	rr2 := httptest.NewRecorder()

	authHandler.ServeHTTP(rr2, req2)
	if rr2.Code != http.StatusOK {
		t.Errorf("expected status 200, got %v", rr2.Code)
	}

	hitsAfter := atomic.LoadInt64(&idp.hitCount)
	if hitsAfter != 1 {
		t.Errorf("expected no additional JWKS endpoint fetches (still 1), got %d", hitsAfter)
	}

	// --- TEST CASE 2: Key Rotation & Automatic Cache Busting ---
	// Generate Key 2 on the server (Simulated Rotation)
	_, err = idp.generateKey("key-2")
	if err != nil {
		t.Fatalf("failed to generate key-2: %v", err)
	}

	claims2 := &Claims{
		Scope: "read-health",
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(1 * time.Hour)),
			Issuer:    "https://auth.mydomain.com",
			Subject:   "user2",
		},
	}
	token2, err := idp.createToken("key-2", claims2)
	if err != nil {
		t.Fatalf("failed to create token for key-2: %v", err)
	}

	req3 := httptest.NewRequest(http.MethodGet, "/health", nil)
	req3.Header.Set("Authorization", "Bearer "+token2)
	rr3 := httptest.NewRecorder()

	authHandler.ServeHTTP(rr3, req3)
	if rr3.Code != http.StatusOK {
		t.Errorf("expected status 200 for rotated key token, got %v: %s", rr3.Code, rr3.Body.String())
	}

	hitsAfterRotation := atomic.LoadInt64(&idp.hitCount)
	if hitsAfterRotation <= 1 {
		t.Errorf("expected JWKS fetch to bust cache on new kid, got %d hits total", hitsAfterRotation)
	}

	// --- TEST CASE 3: Rejection of Developer Backdoor and Symmetric Keys ---
	// 3a: previous "valid-token" bypass string
	reqBypass := httptest.NewRequest(http.MethodGet, "/health", nil)
	reqBypass.Header.Set("Authorization", "Bearer valid-token")
	rrBypass := httptest.NewRecorder()

	authHandler.ServeHTTP(rrBypass, reqBypass)
	if rrBypass.Code != http.StatusUnauthorized {
		t.Errorf("expected backdoor 'valid-token' to be rejected with 401, got %v", rrBypass.Code)
	}

	// 3b: symmetric key signing (HS256) instead of RS256
	hsToken := jwt.NewWithClaims(jwt.SigningMethodHS256, claims1)
	hsTokenString, err := hsToken.SignedString([]byte("secret"))
	if err == nil {
		reqHS := httptest.NewRequest(http.MethodGet, "/health", nil)
		reqHS.Header.Set("Authorization", "Bearer "+hsTokenString)
		rrHS := httptest.NewRecorder()

		authHandler.ServeHTTP(rrHS, reqHS)
		if rrHS.Code != http.StatusUnauthorized {
			t.Errorf("expected symmetric HS256 token to be rejected with 401, got %v", rrHS.Code)
		}
	}

	// --- TEST CASE 4: Fail Securely when JWKS is Unreachable and Key not Cached ---
	idp.setStatusCode(http.StatusInternalServerError)
	
	// Try a completely new token with an unknown kid
	claimsUnknown := &Claims{
		Scope: "read-health",
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(1 * time.Hour)),
			Issuer:    "https://auth.mydomain.com",
			Subject:   "unknown-user",
		},
	}
	
	// Create token with private key 1 but a fake kid "key-unknown"
	tokenUnknown := jwt.NewWithClaims(jwt.SigningMethodRS256, claimsUnknown)
	tokenUnknown.Header["kid"] = "key-unknown"
	tokenUnknownString, _ := tokenUnknown.SignedString(priv1)

	reqUnknown := httptest.NewRequest(http.MethodGet, "/health", nil)
	reqUnknown.Header.Set("Authorization", "Bearer "+tokenUnknownString)
	rrUnknown := httptest.NewRecorder()

	authHandler.ServeHTTP(rrUnknown, reqUnknown)
	if rrUnknown.Code != http.StatusUnauthorized {
		t.Errorf("expected unauthorized when JWKS endpoint fails and key is uncached, got %v", rrUnknown.Code)
	}
}
