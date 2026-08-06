package identity

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestIdentityServiceFlow(t *testing.T) {
	// Initialize in-memory SQLite database
	db, err := InitDB(":memory:")
	if err != nil {
		t.Fatalf("Failed to initialize test DB: %v", err)
	}
	defer db.Close()

	server := NewServer(db)

	// Step 1: User Registration
	regReq := RegisterRequest{
		Username: "testuser",
		Email:    "test@example.com",
		Password: "strongpassword123",
	}
	body, _ := json.Marshal(regReq)
	req := httptest.NewRequest(http.MethodPost, "/api/register", bytes.NewBuffer(body))
	w := httptest.NewRecorder()

	server.RegisterHandler(w, req)

	if w.Code != http.StatusCreated {
		t.Errorf("Expected register status 201, got %d. Body: %s", w.Code, w.Body.String())
	}

	var regResp map[string]interface{}
	_ = json.Unmarshal(w.Body.Bytes(), &regResp)
	if regResp["status"] != "success" {
		t.Errorf("Expected success registration, got %v", regResp)
	}

	// Try registering the same user again (should fail)
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/register", bytes.NewBuffer(body))
	server.RegisterHandler(w, req)
	if w.Code != http.StatusConflict {
		t.Errorf("Expected status 409 for duplicate registration, got %d", w.Code)
	}

	// Step 2: Login (No MFA configured yet)
	loginReq := LoginRequest{
		Username:   "testuser",
		Password:   "strongpassword123",
		DeviceName: "Go Test Client",
		Location:   "San Jose, CA",
	}
	body, _ = json.Marshal(loginReq)
	req = httptest.NewRequest(http.MethodPost, "/api/login", bytes.NewBuffer(body))
	req.Header.Set("User-Agent", "GoTestUA")
	w = httptest.NewRecorder()

	server.LoginHandler(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("Expected login status 200, got %d. Body: %s", w.Code, w.Body.String())
	}

	var loginResp map[string]interface{}
	_ = json.Unmarshal(w.Body.Bytes(), &loginResp)
	if loginResp["status"] != "success" {
		t.Fatalf("Expected success login, got %v", loginResp)
	}

	token, ok := loginResp["token"].(string)
	if !ok || token == "" {
		t.Fatalf("Expected session token in login response, got empty")
	}

	// Step 3: MFA Setup (requires auth)
	setupReq := MFASetupRequest{Type: "totp"}
	body, _ = json.Marshal(setupReq)
	req = httptest.NewRequest(http.MethodPost, "/api/mfa/setup", bytes.NewBuffer(body))
	req.Header.Set("Authorization", "Bearer "+token)
	w = httptest.NewRecorder()

	// Use AuthMiddleware to protect MFA setup
	authHandler := server.AuthMiddleware(server.MFASetupHandler)
	authHandler(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("Expected MFA setup status 200, got %d. Body: %s", w.Code, w.Body.String())
	}

	var setupResp map[string]interface{}
	_ = json.Unmarshal(w.Body.Bytes(), &setupResp)
	secret, _ := setupResp["secret"].(string)
	otpauthURL, _ := setupResp["otpauth_url"].(string)
	if secret == "" || !strings.Contains(otpauthURL, secret) {
		t.Errorf("Expected valid secret and OTPAuth URL, got secret: %s, url: %s", secret, otpauthURL)
	}

	rawRecoveryCodes, ok := setupResp["recovery_codes"].([]interface{})
	if !ok || len(rawRecoveryCodes) != 8 {
		t.Fatalf("Expected 8 recovery codes, got %v", setupResp["recovery_codes"])
	}
	recoveryCodes := make([]string, len(rawRecoveryCodes))
	for i, v := range rawRecoveryCodes {
		recoveryCodes[i] = v.(string)
	}

	// Step 4: Validate and Enable MFA (Verify using invalid code first)
	verifyReq := MFAVerifyRequest{Code: "000000"}
	body, _ = json.Marshal(verifyReq)
	req = httptest.NewRequest(http.MethodPost, "/api/mfa/verify", bytes.NewBuffer(body))
	req.Header.Set("Authorization", "Bearer "+token)
	w = httptest.NewRecorder()

	authVerifyHandler := server.AuthMiddleware(server.MFAVerifyHandler)
	authVerifyHandler(w, req)

	if w.Code == http.StatusOK {
		t.Errorf("Expected failure for invalid MFA verification code, got status 200")
	}

	// Verify using the correct TOTP code
	// We'll generate a real code for the secret at this current time
	// Calculate a simple valid code for our custom function
	// We'll use the ValidateTOTPCode generator inside of a loop to find a code, or just run TOTP generation:
	var correctCode string
	for c := 0; c < 1000000; c++ {
		codeStr := fmt.Sprintf("%06d", c)
		if ValidateTOTPCode(secret, codeStr, time.Now()) {
			correctCode = codeStr
			break
		}
	}

	if correctCode == "" {
		t.Fatalf("Failed to pre-generate a valid TOTP code for testing")
	}

	verifyReq = MFAVerifyRequest{Code: correctCode}
	body, _ = json.Marshal(verifyReq)
	req = httptest.NewRequest(http.MethodPost, "/api/mfa/verify", bytes.NewBuffer(body))
	req.Header.Set("Authorization", "Bearer "+token)
	w = httptest.NewRecorder()
	authVerifyHandler(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("Expected MFA verification status 200, got %d. Body: %s", w.Code, w.Body.String())
	}

	// Step 5: Login again (now MFA is enabled, should return challenge)
	w = httptest.NewRecorder()
	body, _ = json.Marshal(loginReq)
	req = httptest.NewRequest(http.MethodPost, "/api/login", bytes.NewBuffer(body))
	server.LoginHandler(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("Expected login status 200, got %d. Body: %s", w.Code, w.Body.String())
	}

	var loginMfar map[string]interface{}
	_ = json.Unmarshal(w.Body.Bytes(), &loginMfar)
	if loginMfar["status"] != "mfa_required" {
		t.Fatalf("Expected status mfa_required, got %v", loginMfar)
	}

	mfaToken, _ := loginMfar["mfa_token"].(string)
	if mfaToken == "" {
		t.Fatalf("Expected MFA challenge token, got empty")
	}

	// Step 6: Complete Login using a recovery backup code
	loginMfaReq := LoginMFARequest{
		MFAToken:   mfaToken,
		Code:       recoveryCodes[0],
		DeviceName: "Backup Recovery Device",
		Location:   "Houston, TX",
	}
	body, _ = json.Marshal(loginMfaReq)
	req = httptest.NewRequest(http.MethodPost, "/api/login/mfa", bytes.NewBuffer(body))
	w = httptest.NewRecorder()

	server.LoginMFAHandler(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("Expected login/mfa status 200, got %d. Body: %s", w.Code, w.Body.String())
	}

	var loginMfaResp map[string]interface{}
	_ = json.Unmarshal(w.Body.Bytes(), &loginMfaResp)
	mfaSessionToken, _ := loginMfaResp["token"].(string)
	if mfaSessionToken == "" {
		t.Fatalf("Expected new session token after recovery code login, got empty")
	}

	// Try using the same backup code again (should fail because it's already used)
	w = httptest.NewRecorder()
	body, _ = json.Marshal(loginMfaReq)
	req = httptest.NewRequest(http.MethodPost, "/api/login/mfa", bytes.NewBuffer(body))
	server.LoginMFAHandler(w, req)
	if w.Code == http.StatusOK {
		t.Errorf("Expected failure when reusing already consumed backup code")
	}

	// Step 7: Retrieve Active Devices & Sessions
	req = httptest.NewRequest(http.MethodGet, "/api/sessions", nil)
	req.Header.Set("Authorization", "Bearer "+mfaSessionToken)
	w = httptest.NewRecorder()

	authSessionsHandler := server.AuthMiddleware(server.GetSessionsHandler)
	authSessionsHandler(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("Expected get sessions status 200, got %d. Body: %s", w.Code, w.Body.String())
	}

	var sessionsResp map[string]interface{}
	_ = json.Unmarshal(w.Body.Bytes(), &sessionsResp)
	sessionsList, ok := sessionsResp["sessions"].([]interface{})
	if !ok || len(sessionsList) == 0 {
		t.Fatalf("Expected at least one active session, got %v", sessionsResp)
	}

	// Find the session ID to revoke (we can revoke the original session we logged in with)
	var firstSessionID string
	var currentSessionID string
	for _, sVal := range sessionsList {
		sMap := sVal.(map[string]interface{})
		sID := sMap["session_id"].(string)
		isCurrent := sMap["is_current"].(bool)
		deviceName := sMap["device_name"].(string)
		location := sMap["location"].(string)

		if isCurrent {
			currentSessionID = sID
			if deviceName != "Backup Recovery Device" || location != "Houston, TX" {
				t.Errorf("Unexpected device metadata in active session: device: %s, location: %s", deviceName, location)
			}
		} else {
			firstSessionID = sID
		}
	}

	if currentSessionID == "" {
		t.Errorf("Expected current session to be marked")
	}

	// Revoke the first session
	if firstSessionID != "" {
		revokeReq := RevokeSessionRequest{SessionID: firstSessionID}
		body, _ = json.Marshal(revokeReq)
		req = httptest.NewRequest(http.MethodPost, "/api/sessions/revoke", bytes.NewBuffer(body))
		req.Header.Set("Authorization", "Bearer "+mfaSessionToken)
		w = httptest.NewRecorder()

		authRevokeHandler := server.AuthMiddleware(server.RevokeSessionHandler)
		authRevokeHandler(w, req)

		if w.Code != http.StatusOK {
			t.Errorf("Expected revoke session 200, got %d. Body: %s", w.Code, w.Body.String())
		}
	}

	// Step 8: Logout
	req = httptest.NewRequest(http.MethodPost, "/api/logout", nil)
	req.Header.Set("Authorization", "Bearer "+mfaSessionToken)
	w = httptest.NewRecorder()

	authLogoutHandler := server.AuthMiddleware(server.LogoutHandler)
	authLogoutHandler(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("Expected logout status 200, got %d. Body: %s", w.Code, w.Body.String())
	}

	// Try using the session token after logging out (should be unauthorized)
	req = httptest.NewRequest(http.MethodGet, "/api/sessions", nil)
	req.Header.Set("Authorization", "Bearer "+mfaSessionToken)
	w = httptest.NewRecorder()
	authSessionsHandler(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Errorf("Expected status 401 using a logged out session, got %d", w.Code)
	}
}

func TestNewSecurityFlows(t *testing.T) {
	db, err := InitDB(":memory:")
	if err != nil {
		t.Fatalf("Failed to initialize test DB: %v", err)
	}
	defer db.Close()

	server := NewServer(db)

	// Register user
	regReq := RegisterRequest{
		Username: "newuser",
		Email:    "new@example.com",
		Password: "password123",
	}
	body, _ := json.Marshal(regReq)
	req := httptest.NewRequest(http.MethodPost, "/api/register", bytes.NewBuffer(body))
	w := httptest.NewRecorder()
	server.RegisterHandler(w, req)
	if w.Code != http.StatusCreated {
		t.Fatalf("Expected 201, got %d", w.Code)
	}

	// Login user (normal login, registers device)
	loginReq := LoginRequest{
		Username:   "newuser",
		Password:   "password123",
		DeviceName: "iPhone 15 Pro",
		Location:   "New York, NY",
	}
	body, _ = json.Marshal(loginReq)
	req = httptest.NewRequest(http.MethodPost, "/api/login", bytes.NewBuffer(body))
	req.Header.Set("User-Agent", "iOS-App")
	w = httptest.NewRecorder()
	server.LoginHandler(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("Expected 200, got %d", w.Code)
	}

	var loginResp map[string]interface{}
	_ = json.Unmarshal(w.Body.Bytes(), &loginResp)
	token := loginResp["token"].(string)

	// 1. Session Validation
	req = httptest.NewRequest(http.MethodGet, "/api/session/validate", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	w = httptest.NewRecorder()
	server.AuthMiddleware(server.SessionValidateHandler)(w, req)
	if w.Code != http.StatusOK {
		t.Errorf("Expected 200, got %d", w.Code)
	}
	var valResp map[string]interface{}
	_ = json.Unmarshal(w.Body.Bytes(), &valResp)
	if valResp["status"] != "success" {
		t.Errorf("Expected validate success, got: %v", valResp)
	}

	// 2. Token Refresh
	req = httptest.NewRequest(http.MethodPost, "/api/session/refresh", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	w = httptest.NewRecorder()
	server.AuthMiddleware(server.SessionRefreshHandler)(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("Expected 200 on refresh, got %d. Body: %s", w.Code, w.Body.String())
	}
	var refreshResp map[string]interface{}
	_ = json.Unmarshal(w.Body.Bytes(), &refreshResp)
	newToken := refreshResp["token"].(string)
	if newToken == "" || newToken == token {
		t.Errorf("Expected new different token, got: %s", newToken)
	}

	// Old token should now be invalid/revoked
	req = httptest.NewRequest(http.MethodGet, "/api/session/validate", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	w = httptest.NewRecorder()
	server.AuthMiddleware(server.SessionValidateHandler)(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Errorf("Expected old token to be unauthorized after refresh, got %d", w.Code)
	}

	// New token should be valid
	req = httptest.NewRequest(http.MethodGet, "/api/session/validate", nil)
	req.Header.Set("Authorization", "Bearer "+newToken)
	w = httptest.NewRecorder()
	server.AuthMiddleware(server.SessionValidateHandler)(w, req)
	if w.Code != http.StatusOK {
		t.Errorf("Expected new token to be valid, got %d", w.Code)
	}

	// 3. Password Reset Flow
	resetReq := PasswordResetRequestPayload{
		Email: "new@example.com",
	}
	body, _ = json.Marshal(resetReq)
	req = httptest.NewRequest(http.MethodPost, "/api/password-reset/request", bytes.NewBuffer(body))
	w = httptest.NewRecorder()
	server.PasswordResetRequestHandler(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("Expected 200 on reset request, got %d", w.Code)
	}
	var resetResp map[string]interface{}
	_ = json.Unmarshal(w.Body.Bytes(), &resetResp)
	resetToken := resetResp["token"].(string)
	if resetToken == "" {
		t.Fatalf("Expected password reset token")
	}

	// Complete Reset with invalid token
	completeReq := PasswordResetCompletePayload{
		Token:       "invalid-token",
		NewPassword: "newpassword789",
	}
	body, _ = json.Marshal(completeReq)
	req = httptest.NewRequest(http.MethodPost, "/api/password-reset/complete", bytes.NewBuffer(body))
	w = httptest.NewRecorder()
	server.PasswordResetCompleteHandler(w, req)
	if w.Code == http.StatusOK {
		t.Errorf("Expected error completing reset with invalid token")
	}

	// Complete Reset with valid token
	completeReq.Token = resetToken
	body, _ = json.Marshal(completeReq)
	req = httptest.NewRequest(http.MethodPost, "/api/password-reset/complete", bytes.NewBuffer(body))
	w = httptest.NewRecorder()
	server.PasswordResetCompleteHandler(w, req)
	if w.Code != http.StatusOK {
		t.Errorf("Expected 200 on complete reset, got %d. Body: %s", w.Code, w.Body.String())
	}

	// Verify we can login with the new password
	loginReq2 := LoginRequest{
		Username:   "newuser",
		Password:   "newpassword789",
		DeviceName: "iPad Mini",
		Location:   "Boston, MA",
	}
	body, _ = json.Marshal(loginReq2)
	req = httptest.NewRequest(http.MethodPost, "/api/login", bytes.NewBuffer(body))
	w = httptest.NewRecorder()
	server.LoginHandler(w, req)
	if w.Code != http.StatusOK {
		t.Errorf("Expected successful login with new password, got %d", w.Code)
	}
	var loginResp2 map[string]interface{}
	_ = json.Unmarshal(w.Body.Bytes(), &loginResp2)
	token2 := loginResp2["token"].(string)

	// 4. Audit logs checking
	req = httptest.NewRequest(http.MethodGet, "/api/audit-logs", nil)
	req.Header.Set("Authorization", "Bearer "+token2)
	w = httptest.NewRecorder()
	server.AuthMiddleware(server.GetAuditLogsHandler)(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("Expected 200 on get audit logs, got %d", w.Code)
	}

	var auditResp map[string]interface{}
	_ = json.Unmarshal(w.Body.Bytes(), &auditResp)
	logsList, ok := auditResp["logs"].([]interface{})
	if !ok {
		t.Fatalf("Expected list of logs, got: %v", auditResp["logs"])
	}

	// Should have multiple audit logs: register, login_success, token_refresh, password_reset_request, password_reset_complete, login_success
	if len(logsList) < 5 {
		t.Errorf("Expected at least 5 audit logs, got %d", len(logsList))
	}

	// Verify some metadata in the logs
	foundDevice := false
	for _, lVal := range logsList {
		lMap := lVal.(map[string]interface{})
		eventType := lMap["event_type"].(string)
		deviceName := lMap["device_name"].(string)
		location := lMap["location"].(string)

		if eventType == "login_success" && deviceName == "iPhone 15 Pro" && location == "New York, NY" {
			foundDevice = true
		}
	}
	if !foundDevice {
		t.Errorf("Expected to find specific login_success device metadata in audit logs")
	}
}

