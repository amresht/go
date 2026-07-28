package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestAuthServer(t *testing.T) {
	// Initialize global variables for testing
	dbAdapter = NewDBAdapter("", "", "", "") // Will run in mock mode
	tokenService = NewTokenService("test-secret-key")

	// 1. Test Health Check
	req, err := http.NewRequest("GET", "/health", nil)
	if err != nil {
		t.Fatal(err)
	}
	rr := httptest.NewRecorder()
	handler := http.HandlerFunc(handleAll)
	handler.ServeHTTP(rr, req)

	if status := rr.Code; status != http.StatusOK {
		t.Errorf("health check returned wrong status code: got %v want %v", status, http.StatusOK)
	}

	var healthRes map[string]string
	if err := json.Unmarshal(rr.Body.Bytes(), &healthRes); err != nil {
		t.Fatalf("Failed to parse health response: %v", err)
	}
	if healthRes["status"] != "healthy" {
		t.Errorf("expected status healthy, got %v", healthRes["status"])
	}

	// 2. Test MFA endpoint returns default "disabled" status
	reqMFA, err := http.NewRequest("GET", "/auth/mfa/status", nil)
	if err != nil {
		t.Fatal(err)
	}
	rrMFA := httptest.NewRecorder()
	handler.ServeHTTP(rrMFA, reqMFA)

	if status := rrMFA.Code; status != http.StatusOK {
		t.Errorf("MFA returned wrong status code: got %v want %v", status, http.StatusOK)
	}

	var mfaRes map[string]interface{}
	if err := json.Unmarshal(rrMFA.Body.Bytes(), &mfaRes); err != nil {
		t.Fatalf("Failed to parse MFA response: %v", err)
	}
	if mfaRes["status"] != "inactive" || mfaRes["enabled"] != false {
		t.Errorf("unexpected MFA response: %v", mfaRes)
	}

	// 3. Test Device Tracking endpoint returns success
	reqDevice, err := http.NewRequest("POST", "/auth/device/track", bytes.NewBufferString(`{"device_name":"Pixel 8"}`))
	if err != nil {
		t.Fatal(err)
	}
	rrDevice := httptest.NewRecorder()
	handler.ServeHTTP(rrDevice, reqDevice)

	if status := rrDevice.Code; status != http.StatusOK {
		t.Errorf("Device returned wrong status code: got %v want %v", status, http.StatusOK)
	}

	var deviceRes map[string]interface{}
	if err := json.Unmarshal(rrDevice.Body.Bytes(), &deviceRes); err != nil {
		t.Fatalf("Failed to parse Device response: %v", err)
	}
	if deviceRes["status"] != "success" {
		t.Errorf("expected Device status success, got %v", deviceRes["status"])
	}

	// 4. Test Login with seeded credentials
	loginBody := `{"username": "admin", "password": "password"}`
	reqLogin, err := http.NewRequest("POST", "/auth/login", bytes.NewBufferString(loginBody))
	if err != nil {
		t.Fatal(err)
	}
	rrLogin := httptest.NewRecorder()
	handler.ServeHTTP(rrLogin, reqLogin)

	if status := rrLogin.Code; status != http.StatusOK {
		t.Errorf("login returned wrong status code: got %v want %v", status, http.StatusOK)
	}

	var loginRes map[string]interface{}
	if err := json.Unmarshal(rrLogin.Body.Bytes(), &loginRes); err != nil {
		t.Fatalf("Failed to parse login response: %v", err)
	}
	if loginRes["status"] != "success" || loginRes["token"] == "" {
		t.Errorf("unexpected login response: %v", loginRes)
	}

	// 5. Test Login with bad credentials
	badLoginBody := `{"username": "admin", "password": "wrong-password"}`
	reqBadLogin, err := http.NewRequest("POST", "/auth/login", bytes.NewBufferString(badLoginBody))
	if err != nil {
		t.Fatal(err)
	}
	rrBadLogin := httptest.NewRecorder()
	handler.ServeHTTP(rrBadLogin, reqBadLogin)

	if status := rrBadLogin.Code; status != http.StatusUnauthorized {
		t.Errorf("bad login returned wrong status code: got %v want %v", status, http.StatusUnauthorized)
	}

	// 6. Test User Registration and then Login
	regBody := `{"username": "newuser", "password": "securepassword"}`
	reqReg, err := http.NewRequest("POST", "/auth/register", bytes.NewBufferString(regBody))
	if err != nil {
		t.Fatal(err)
	}
	rrReg := httptest.NewRecorder()
	handler.ServeHTTP(rrReg, reqReg)

	if status := rrReg.Code; status != http.StatusCreated {
		t.Errorf("registration returned wrong status code: got %v want %v", status, http.StatusCreated)
	}

	// Check login for newly registered user
	newLoginBody := `{"username": "newuser", "password": "securepassword"}`
	reqNewLogin, err := http.NewRequest("POST", "/auth/login", bytes.NewBufferString(newLoginBody))
	if err != nil {
		t.Fatal(err)
	}
	rrNewLogin := httptest.NewRecorder()
	handler.ServeHTTP(rrNewLogin, reqNewLogin)

	if status := rrNewLogin.Code; status != http.StatusOK {
		t.Errorf("login for new user returned wrong status code: got %v want %v", status, http.StatusOK)
	}

	var newLoginRes map[string]interface{}
	if err := json.Unmarshal(rrNewLogin.Body.Bytes(), &newLoginRes); err != nil {
		t.Fatalf("Failed to parse new user login response: %v", err)
	}
	if newLoginRes["status"] != "success" || newLoginRes["token"] == "" {
		t.Errorf("unexpected login response for new user: %v", newLoginRes)
	}
}
