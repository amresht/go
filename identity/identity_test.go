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

func TestLegacyAndIndexedBackupCodes(t *testing.T) {
	db, err := InitDB(":memory:")
	if err != nil {
		t.Fatalf("Failed to initialize test DB: %v", err)
	}
	defer db.Close()

	// Register user
	userID, err := db.CreateUser("legacyuser", "legacy@example.com", "passwordhash123")
	if err != nil {
		t.Fatalf("Failed to create user: %v", err)
	}

	// Manually insert legacy unindexed backup codes (storing plaintext in 'code', and leaving fast_hash/slow_hash empty)
	_, err = db.Exec(`
		INSERT INTO backup_codes (user_id, code, used)
		VALUES (?, 'legacy01', 0), (?, 'legacy02', 0), (?, 'legacy03', 0)
	`, userID, userID, userID)
	if err != nil {
		t.Fatalf("Failed to insert legacy backup codes: %v", err)
	}

	// Verify unindexed legacy backup code works on first attempt
	ok, err := db.UseBackupCode(userID, "legacy01")
	if err != nil {
		t.Fatalf("UseBackupCode failed for legacy01: %v", err)
	}
	if !ok {
		t.Fatalf("Expected legacy01 to be a valid backup code")
	}

	// Wait briefly for the background migration goroutine to finish
	time.Sleep(150 * time.Millisecond)

	// Verify legacy01 is now marked as used
	var used int
	err = db.QueryRow(`SELECT used FROM backup_codes WHERE user_id = ? AND code = 'legacy01'`, userID).Scan(&used)
	if err != nil {
		t.Fatalf("Failed to query used status of legacy01: %v", err)
	}
	if used != 1 {
		t.Errorf("Expected legacy01 to be used, got %d", used)
	}

	// Verify the remaining legacy codes ('legacy02' and 'legacy03') have been upgraded to the indexed format:
	// They should have their 'code' column cleared and their 'fast_hash'/'slow_hash' columns populated.
	var code, fHash, sHash string
	err = db.QueryRow(`
		SELECT code, coalesce(fast_hash, ''), coalesce(slow_hash, ''), used 
		FROM backup_codes 
		WHERE user_id = ? AND fast_hash = ?
	`, userID, fastHash("legacy02")).Scan(&code, &fHash, &sHash, &used)
	if err != nil {
		t.Fatalf("Failed to query migrated backup code legacy02: %v", err)
	}
	if code != "" {
		t.Errorf("Expected plaintext code column to be cleared, got %q", code)
	}
	if fHash != fastHash("legacy02") {
		t.Errorf("Expected fast_hash to be %s, got %s", fastHash("legacy02"), fHash)
	}
	if sHash == "" {
		t.Errorf("Expected slow_hash to be populated")
	}
	if used != 0 {
		t.Errorf("Expected migrated legacy02 to be unused, got %d", used)
	}

	// Verify that we can log in with a migrated backup code 'legacy02' (now using indexed fast lookup and single bcrypt check)
	ok, err = db.UseBackupCode(userID, "legacy02")
	if err != nil {
		t.Fatalf("UseBackupCode failed for migrated legacy02: %v", err)
	}
	if !ok {
		t.Fatalf("Expected migrated legacy02 to be successfully validated")
	}

	// Verify that a nonexistent backup code immediately fails without matching
	ok, err = db.UseBackupCode(userID, "nonexistent")
	if err != nil {
		t.Fatalf("UseBackupCode failed for nonexistent: %v", err)
	}
	if ok {
		t.Fatalf("Expected nonexistent backup code to fail")
	}
}

func TestLoginMFARateLimiter(t *testing.T) {
	db, err := InitDB(":memory:")
	if err != nil {
		t.Fatalf("Failed to initialize test DB: %v", err)
	}
	defer db.Close()

	server := NewServer(db)

	// Create user
	userID, err := db.CreateUser("ratelimituser", "ratelimit@example.com", "password123")
	if err != nil {
		t.Fatalf("Failed to create user: %v", err)
	}

	// Enable MFA for this user
	secret := "SECRET12345"
	mfaType := "totp"
	err = db.UpdateUserMFA(userID, true, secret, mfaType)
	if err != nil {
		t.Fatalf("Failed to enable MFA: %v", err)
	}

	// Generate MFA Token (Challenge Token)
	mfaToken, err := GenerateToken()
	if err != nil {
		t.Fatalf("Failed to generate MFA token: %v", err)
	}
	expiresAt := time.Now().Add(5 * time.Minute)
	if err := db.CreateMFAChallenge(mfaToken, userID, expiresAt); err != nil {
		t.Fatalf("Failed to create MFA challenge: %v", err)
	}

	// Perform 3 failed attempts
	for i := 1; i <= 3; i++ {
		loginMfaReq := LoginMFARequest{
			MFAToken: mfaToken,
			Code:     fmt.Sprintf("wrong-%d", i),
		}
		body, _ := json.Marshal(loginMfaReq)
		req := httptest.NewRequest(http.MethodPost, "/api/login/mfa", bytes.NewBuffer(body))
		w := httptest.NewRecorder()

		server.LoginMFAHandler(w, req)

		if w.Code != http.StatusUnauthorized {
			t.Errorf("Attempt %d: expected status 401, got %d. Body: %s", i, w.Code, w.Body.String())
		}
	}

	// The 4th attempt should be blocked by the rate limiter (returning 429 Too Many Requests)
	loginMfaReq := LoginMFARequest{
		MFAToken: mfaToken,
		Code:     "123456", // even if it were the correct code
	}
	body, _ := json.Marshal(loginMfaReq)
	req := httptest.NewRequest(http.MethodPost, "/api/login/mfa", bytes.NewBuffer(body))
	w := httptest.NewRecorder()

	server.LoginMFAHandler(w, req)

	if w.Code != http.StatusTooManyRequests {
		t.Errorf("Expected 4th attempt to be blocked with status 429, got %d. Body: %s", w.Code, w.Body.String())
	}

	// Verify that a different session (different mfa token) is NOT blocked
	mfaToken2, err := GenerateToken()
	if err != nil {
		t.Fatalf("Failed to generate second MFA token: %v", err)
	}
	if err := db.CreateMFAChallenge(mfaToken2, userID, expiresAt); err != nil {
		t.Fatalf("Failed to create second MFA challenge: %v", err)
	}

	loginMfaReq2 := LoginMFARequest{
		MFAToken: mfaToken2,
		Code:     "wrong-code-2",
	}
	body2, _ := json.Marshal(loginMfaReq2)
	req2 := httptest.NewRequest(http.MethodPost, "/api/login/mfa", bytes.NewBuffer(body2))
	w2 := httptest.NewRecorder()

	server.LoginMFAHandler(w2, req2)

	// Since this is the first attempt on token 2, it should return 401, not 429!
	if w2.Code != http.StatusUnauthorized {
		t.Errorf("Expected 401 on new session token, got %d. Body: %s", w2.Code, w2.Body.String())
	}
}
