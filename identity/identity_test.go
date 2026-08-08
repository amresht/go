package identity

import (
	"bytes"
	"database/sql"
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

func TestHybridBackupCodeAndRateLimiting(t *testing.T) {
	// 1. Initialize DB and Server
	db, err := InitDB(":memory:")
	if err != nil {
		t.Fatalf("Failed to initialize test DB: %v", err)
	}
	defer db.Close()

	server := NewServer(db)

	// Register a test user
	userID, err := db.CreateUser("user_hybrid", "hybrid@example.com", "hash")
	if err != nil {
		t.Fatalf("Failed to create user: %v", err)
	}

	// 2. Test fast indexed lookup (indexed backup codes)
	// Let's generate and save backup codes using the updated SaveBackupCodes
	originalCodes := []string{"code1111", "code2222", "code3333"}
	err = db.SaveBackupCodes(userID, originalCodes)
	if err != nil {
		t.Fatalf("Failed to save backup codes: %v", err)
	}

	// Let's verify that plaintext code is NOT stored in the database
	var storedPlaintext string
	err = db.QueryRow("SELECT code FROM backup_codes WHERE user_id = ? LIMIT 1", userID).Scan(&storedPlaintext)
	if err != nil {
		t.Fatalf("Failed to query backup codes: %v", err)
	}
	if storedPlaintext != "" {
		t.Errorf("Expected stored plaintext code to be empty, got %q", storedPlaintext)
	}

	// Verify a valid backup code succeeds
	success, err := db.UseBackupCode(userID, "code1111")
	if err != nil {
		t.Fatalf("UseBackupCode failed: %v", err)
	}
	if !success {
		t.Errorf("Expected backup code validation to succeed")
	}

	// Verify that code is now marked used
	success, err = db.UseBackupCode(userID, "code1111")
	if err != nil {
		t.Fatalf("UseBackupCode failed: %v", err)
	}
	if success {
		t.Errorf("Expected used backup code validation to fail")
	}

	// Verify invalid code fails
	success, err = db.UseBackupCode(userID, "invalidcode")
	if err != nil {
		t.Fatalf("UseBackupCode failed: %v", err)
	}
	if success {
		t.Errorf("Expected invalid backup code validation to fail")
	}

	// 3. Test legacy unindexed backup code fallback & auto-migration
	// Manually insert legacy unindexed backup codes
	_, err = db.Exec(`
		INSERT INTO backup_codes (user_id, code, fast_hash, slow_hash, used)
		VALUES (?, ?, NULL, NULL, 0)
	`, userID, "legacy_code_1")
	if err != nil {
		t.Fatalf("Failed to insert legacy code 1: %v", err)
	}
	_, err = db.Exec(`
		INSERT INTO backup_codes (user_id, code, fast_hash, slow_hash, used)
		VALUES (?, ?, NULL, NULL, 0)
	`, userID, "legacy_code_2")
	if err != nil {
		t.Fatalf("Failed to insert legacy code 2: %v", err)
	}

	// Verify using legacy_code_1 succeeds and migrates remaining codes
	success, err = db.UseBackupCode(userID, "legacy_code_1")
	if err != nil {
		t.Fatalf("UseBackupCode legacy failed: %v", err)
	}
	if !success {
		t.Errorf("Expected legacy backup code validation to succeed")
	}

	// Verify legacy_code_1 is marked as used
	success, err = db.UseBackupCode(userID, "legacy_code_1")
	if err != nil {
		t.Fatalf("UseBackupCode legacy failed: %v", err)
	}
	if success {
		t.Errorf("Expected used legacy backup code to fail")
	}

	// Now check remaining legacy code: legacy_code_2 should have been migrated!
	// It means legacy_code_2 is no longer plaintext, and fast_hash & slow_hash are computed.
	var codeVal string
	var fastHashVal sql.NullString
	var slowHashVal sql.NullString
	err = db.QueryRow("SELECT code, fast_hash, slow_hash FROM backup_codes WHERE user_id = ? AND used = 0", userID).Scan(&codeVal, &fastHashVal, &slowHashVal)
	if err != nil {
		t.Fatalf("Failed to query remaining code: %v", err)
	}
	if codeVal != "" {
		t.Errorf("Expected migrated remaining code's plaintext column to be cleared, got %q", codeVal)
	}
	if !fastHashVal.Valid || fastHashVal.String == "" {
		t.Errorf("Expected migrated remaining code to have fast_hash set")
	}
	if !slowHashVal.Valid || slowHashVal.String == "" {
		t.Errorf("Expected migrated remaining code to have slow_hash set")
	}

	// Verify we can successfully log in using the newly migrated legacy_code_2!
	success, err = db.UseBackupCode(userID, "legacy_code_2")
	if err != nil {
		t.Fatalf("UseBackupCode on migrated legacy code failed: %v", err)
	}
	if !success {
		t.Errorf("Expected validation of migrated legacy code to succeed")
	}

	// 4. Test rate limiting
	// Setup user mfa with totp or a mock secret
	secret := "MYTOTPSECRETMOCK"
	mfaType := "totp"
	err = db.UpdateUserMFA(userID, true, secret, mfaType)
	if err != nil {
		t.Fatalf("UpdateUserMFA failed: %v", err)
	}

	// Create an MFA challenge
	challengeToken, err := GenerateToken()
	if err != nil {
		t.Fatalf("GenerateToken failed: %v", err)
	}
	expiresAt := time.Now().Add(5 * time.Minute)
	err = db.CreateMFAChallenge(challengeToken, userID, expiresAt)
	if err != nil {
		t.Fatalf("CreateMFAChallenge failed: %v", err)
	}

	// We make repeated failed attempts using LoginMFAHandler until blocked
	// Since maxLimit is 5 within 5 minutes, 6th attempt should return 429
	// Let's call LoginMFAHandler repeatedly
	for i := 1; i <= 6; i++ {
		// Since challengeToken is single use and gets deleted on GetMFAChallenge, we recreate it for each attempt
		trialChallenge, err := GenerateToken()
		if err != nil {
			t.Fatalf("GenerateToken failed: %v", err)
		}
		err = db.CreateMFAChallenge(trialChallenge, userID, expiresAt)
		if err != nil {
			t.Fatalf("CreateMFAChallenge failed: %v", err)
		}

		mfaReq := LoginMFARequest{
			MFAToken: trialChallenge,
			Code:     "wrongcode",
		}
		body, _ := json.Marshal(mfaReq)
		req := httptest.NewRequest(http.MethodPost, "/api/login/mfa", bytes.NewBuffer(body))
		req.Header.Set("X-Real-IP", "1.2.3.4") // Fixed IP for rate limiting
		w := httptest.NewRecorder()

		server.LoginMFAHandler(w, req)

		if i <= 5 {
			if w.Code != http.StatusUnauthorized {
				t.Errorf("Attempt %d: expected 401 Unauthorized, got %d. Body: %s", i, w.Code, w.Body.String())
			}
		} else {
			if w.Code != http.StatusTooManyRequests {
				t.Errorf("Attempt %d: expected 429 Too Many Requests, got %d. Body: %s", i, w.Code, w.Body.String())
			}
			if !strings.Contains(w.Body.String(), "Too many failed attempts") {
				t.Errorf("Expected rate limit error message, got %s", w.Body.String())
			}
		}
	}
}
