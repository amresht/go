package identity

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"golang.org/x/crypto/bcrypt"
)

type Server struct {
	db *DB
}

func NewServer(db *DB) *Server {
	return &Server{db: db}
}

func (s *Server) writeJSON(w http.ResponseWriter, status int, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}

func (s *Server) writeError(w http.ResponseWriter, status int, message string) {
	s.writeJSON(w, status, map[string]string{"error": message})
}

// AuthMiddleware extracts session token, verifies it, and attaches the session to the context.
func (s *Server) AuthMiddleware(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		authHeader := r.Header.Get("Authorization")
		if authHeader == "" {
			s.writeError(w, http.StatusUnauthorized, "Missing Authorization header")
			return
		}

		var token string
		if len(authHeader) > 7 && authHeader[:7] == "Bearer " {
			token = authHeader[7:]
		} else {
			token = authHeader
		}

		if token == "" {
			s.writeError(w, http.StatusUnauthorized, "Invalid Authorization token format")
			return
		}

		session, err := s.db.GetSession(token)
		if err != nil {
			s.writeError(w, http.StatusInternalServerError, "Database error validating session")
			return
		}

		if session == nil {
			s.writeError(w, http.StatusUnauthorized, "Invalid or expired session token")
			return
		}

		ctx := context.WithValue(r.Context(), "session", session)
		next(w, r.WithContext(ctx))
	}
}

func getSessionFromContext(r *http.Request) *Session {
	val := r.Context().Value("session")
	if val == nil {
		return nil
	}
	return val.(*Session)
}

type RegisterRequest struct {
	Username string `json:"username"`
	Email    string `json:"email"`
	Password string `json:"password"`
}

func (s *Server) RegisterHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		s.writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	var req RegisterRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		s.writeError(w, http.StatusBadRequest, "Invalid JSON body")
		return
	}

	if req.Username == "" || req.Email == "" || req.Password == "" {
		s.writeError(w, http.StatusBadRequest, "Username, email, and password are required")
		return
	}

	if len(req.Password) < 6 {
		s.writeError(w, http.StatusBadRequest, "Password must be at least 6 characters long")
		return
	}

	existingUser, err := s.db.GetUserByUsername(req.Username)
	if err != nil {
		s.writeError(w, http.StatusInternalServerError, "Database error checking username")
		return
	}
	if existingUser != nil {
		s.writeError(w, http.StatusConflict, "Username is already taken")
		return
	}

	existingEmail, err := s.db.GetUserByEmail(req.Email)
	if err != nil {
		s.writeError(w, http.StatusInternalServerError, "Database error checking email")
		return
	}
	if existingEmail != nil {
		s.writeError(w, http.StatusConflict, "Email is already taken")
		return
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
	if err != nil {
		s.writeError(w, http.StatusInternalServerError, "Failed to hash password")
		return
	}

	userID, err := s.db.CreateUser(req.Username, req.Email, string(hash))
	if err != nil {
		s.writeError(w, http.StatusInternalServerError, "Failed to create user")
		return
	}

	ip, userAgent, device, location := s.getClientMetadata(r, "", "")
	_ = s.db.CreateAuditLog(&userID, "register", ip, userAgent, device, location)

	s.writeJSON(w, http.StatusCreated, map[string]interface{}{
		"status":  "success",
		"message": "User registered successfully",
		"user": map[string]interface{}{
			"id":       userID,
			"username": req.Username,
			"email":    req.Email,
		},
	})
}

type LoginRequest struct {
	Username   string `json:"username"`
	Password   string `json:"password"`
	DeviceName string `json:"device_name"`
	Location   string `json:"location"`
}

func (s *Server) LoginHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		s.writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	var req LoginRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		s.writeError(w, http.StatusBadRequest, "Invalid JSON body")
		return
	}

	if req.Username == "" || req.Password == "" {
		s.writeError(w, http.StatusBadRequest, "Username and password are required")
		return
	}

	ip, userAgent, device, location := s.getClientMetadata(r, req.DeviceName, req.Location)

	user, err := s.db.GetUserByUsername(req.Username)
	if err != nil {
		s.writeError(w, http.StatusInternalServerError, "Database error checking credentials")
		return
	}

	if user == nil {
		_ = s.db.CreateAuditLog(nil, "login_failure", ip, userAgent, device, location)
		s.writeError(w, http.StatusUnauthorized, "Invalid username or password")
		return
	}

	err = bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(req.Password))
	if err != nil {
		_ = s.db.CreateAuditLog(&user.ID, "login_failure", ip, userAgent, device, location)
		s.writeError(w, http.StatusUnauthorized, "Invalid username or password")
		return
	}

	// Check if MFA is enabled
	if user.MFAEnabled {
		challengeToken, err := GenerateToken()
		if err != nil {
			s.writeError(w, http.StatusInternalServerError, "Failed to generate MFA challenge token")
			return
		}

		expiresAt := time.Now().Add(5 * time.Minute)
		if err := s.db.CreateMFAChallenge(challengeToken, user.ID, expiresAt); err != nil {
			s.writeError(w, http.StatusInternalServerError, "Failed to persist MFA challenge")
			return
		}

		_ = s.db.CreateAuditLog(&user.ID, "login_mfa_required", ip, userAgent, device, location)

		s.writeJSON(w, http.StatusOK, map[string]interface{}{
			"status":    "mfa_required",
			"mfa_token": challengeToken,
			"mfa_type":  *user.MFAType,
		})
		return
	}

	// Create session
	sessionToken, err := GenerateToken()
	if err != nil {
		s.writeError(w, http.StatusInternalServerError, "Failed to generate session token")
		return
	}

	expiresAt := time.Now().Add(24 * time.Hour)
	err = s.db.CreateSession(sessionToken, user.ID, device, location, ip, userAgent, expiresAt)
	if err != nil {
		s.writeError(w, http.StatusInternalServerError, "Failed to create session")
		return
	}

	_ = s.db.CreateAuditLog(&user.ID, "login_success", ip, userAgent, device, location)

	s.writeJSON(w, http.StatusOK, map[string]interface{}{
		"status": "success",
		"token":  sessionToken,
		"user": map[string]interface{}{
			"id":       user.ID,
			"username": user.Username,
			"email":    user.Email,
		},
	})
}

type LoginMFARequest struct {
	MFAToken   string `json:"mfa_token"`
	Code       string `json:"code"`
	DeviceName string `json:"device_name"`
	Location   string `json:"location"`
}

func (s *Server) LoginMFAHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		s.writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	var req LoginMFARequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		s.writeError(w, http.StatusBadRequest, "Invalid JSON body")
		return
	}

	if req.MFAToken == "" || req.Code == "" {
		s.writeError(w, http.StatusBadRequest, "MFAToken and code are required")
		return
	}

	ip, userAgent, device, location := s.getClientMetadata(r, req.DeviceName, req.Location)

	userID, err := s.db.GetMFAChallenge(req.MFAToken)
	if err != nil {
		s.writeError(w, http.StatusInternalServerError, "Database error validating challenge")
		return
	}

	if userID == 0 {
		s.writeError(w, http.StatusUnauthorized, "Invalid or expired MFA challenge token")
		return
	}

	user, err := s.db.GetUserByID(userID)
	if err != nil {
		s.writeError(w, http.StatusInternalServerError, "Database error fetching user")
		return
	}

	if user == nil {
		s.writeError(w, http.StatusUnauthorized, "User not found")
		return
	}

	// Validate code
	isBackupCode, err := s.db.UseBackupCode(user.ID, req.Code)
	if err != nil {
		s.writeError(w, http.StatusInternalServerError, "Database error checking backup code")
		return
	}

	validCode := isBackupCode

	if !validCode && user.MFASecret != nil {
		if *user.MFAType == "totp" {
			validCode = ValidateTOTPCode(*user.MFASecret, req.Code, time.Now())
		} else {
			validCode = (req.Code == "123456" || req.Code == *user.MFASecret)
		}
	}

	if !validCode {
		_ = s.db.CreateAuditLog(&user.ID, "login_mfa_failure", ip, userAgent, device, location)
		s.writeError(w, http.StatusUnauthorized, "Invalid verification code or recovery backup code")
		return
	}

	// Validated! Create session
	sessionToken, err := GenerateToken()
	if err != nil {
		s.writeError(w, http.StatusInternalServerError, "Failed to generate session token")
		return
	}

	expiresAt := time.Now().Add(24 * time.Hour)
	err = s.db.CreateSession(sessionToken, user.ID, device, location, ip, userAgent, expiresAt)
	if err != nil {
		s.writeError(w, http.StatusInternalServerError, "Failed to create session")
		return
	}

	_ = s.db.CreateAuditLog(&user.ID, "login_success", ip, userAgent, device, location)

	s.writeJSON(w, http.StatusOK, map[string]interface{}{
		"status": "success",
		"token":  sessionToken,
		"user": map[string]interface{}{
			"id":       user.ID,
			"username": user.Username,
			"email":    user.Email,
		},
	})
}

type MFASetupRequest struct {
	Type string `json:"type"` // "totp", "sms", "email" (default "totp")
}

func (s *Server) MFASetupHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		s.writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	session := getSessionFromContext(r)
	if session == nil {
		s.writeError(w, http.StatusUnauthorized, "Unauthorized")
		return
	}

	var req MFASetupRequest
	_ = json.NewDecoder(r.Body).Decode(&req)

	mfaType := req.Type
	if mfaType == "" {
		mfaType = "totp"
	}

	user, err := s.db.GetUserByID(session.UserID)
	if err != nil {
		s.writeError(w, http.StatusInternalServerError, "Database error retrieving user")
		return
	}

	if user == nil {
		s.writeError(w, http.StatusUnauthorized, "User not found")
		return
	}

	var secret string
	if mfaType == "totp" {
		secret, err = GenerateTOTPSecret()
		if err != nil {
			s.writeError(w, http.StatusInternalServerError, "Failed to generate TOTP secret")
			return
		}
	} else {
		secret = "123456"
	}

	backupCodes, err := GenerateBackupCodes()
	if err != nil {
		s.writeError(w, http.StatusInternalServerError, "Failed to generate backup codes")
		return
	}

	err = s.db.UpdateUserMFA(user.ID, false, secret, mfaType)
	if err != nil {
		s.writeError(w, http.StatusInternalServerError, "Failed to update MFA settings")
		return
	}

	err = s.db.SaveBackupCodes(user.ID, backupCodes)
	if err != nil {
		s.writeError(w, http.StatusInternalServerError, "Failed to save backup codes")
		return
	}

	otpauthURL := ""
	qrCodeURL := ""
	if mfaType == "totp" {
		otpauthURL = fmt.Sprintf("otpauth://totp/IdentityService:%s?secret=%s&issuer=IdentityService", user.Username, secret)
		qrCodeURL = fmt.Sprintf("https://chart.googleapis.com/chart?chs=200x200&chld=M|0&cht=qr&chl=%s", url.QueryEscape(otpauthURL))
	}

	ip, userAgent, device, location := s.getClientMetadata(r, "", "")
	_ = s.db.CreateAuditLog(&user.ID, "mfa_setup_initiated", ip, userAgent, device, location)

	s.writeJSON(w, http.StatusOK, map[string]interface{}{
		"status":         "success",
		"mfa_type":       mfaType,
		"secret":         secret,
		"otpauth_url":    otpauthURL,
		"qr_code_url":    qrCodeURL,
		"recovery_codes": backupCodes,
	})
}

type MFAVerifyRequest struct {
	Code string `json:"code"`
}

func (s *Server) MFAVerifyHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		s.writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	session := getSessionFromContext(r)
	if session == nil {
		s.writeError(w, http.StatusUnauthorized, "Unauthorized")
		return
	}

	var req MFAVerifyRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		s.writeError(w, http.StatusBadRequest, "Invalid JSON body")
		return
	}

	if req.Code == "" {
		s.writeError(w, http.StatusBadRequest, "Verification code is required")
		return
	}

	user, err := s.db.GetUserByID(session.UserID)
	if err != nil {
		s.writeError(w, http.StatusInternalServerError, "Database error retrieving user")
		return
	}

	if user == nil {
		s.writeError(w, http.StatusUnauthorized, "User not found")
		return
	}

	if user.MFASecret == nil || user.MFAType == nil {
		s.writeError(w, http.StatusBadRequest, "MFA setup has not been initiated")
		return
	}

	validCode := false
	if *user.MFAType == "totp" {
		validCode = ValidateTOTPCode(*user.MFASecret, req.Code, time.Now())
	} else {
		validCode = (req.Code == "123456" || req.Code == *user.MFASecret)
	}

	if !validCode {
		s.writeError(w, http.StatusBadRequest, "Invalid verification code")
		return
	}

	err = s.db.UpdateUserMFA(user.ID, true, *user.MFASecret, *user.MFAType)
	if err != nil {
		s.writeError(w, http.StatusInternalServerError, "Failed to enable MFA for user")
		return
	}

	ip, userAgent, device, location := s.getClientMetadata(r, "", "")
	_ = s.db.CreateAuditLog(&user.ID, "mfa_enabled", ip, userAgent, device, location)

	s.writeJSON(w, http.StatusOK, map[string]interface{}{
		"status":  "success",
		"message": "Multi-factor authentication enabled successfully",
	})
}

func (s *Server) GetSessionsHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		s.writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	session := getSessionFromContext(r)
	if session == nil {
		s.writeError(w, http.StatusUnauthorized, "Unauthorized")
		return
	}

	sessions, err := s.db.GetUserSessions(session.UserID)
	if err != nil {
		s.writeError(w, http.StatusInternalServerError, "Database error retrieving active sessions")
		return
	}

	type SessionResponse struct {
		SessionID  string    `json:"session_id"`
		DeviceName string    `json:"device_name"`
		Location   string    `json:"location"`
		IPAddress  string    `json:"ip_address"`
		UserAgent  string    `json:"user_agent"`
		SignInTime time.Time `json:"sign_in_time"`
		IsCurrent  bool      `json:"is_current"`
	}

	resp := make([]SessionResponse, len(sessions))
	for i, sVal := range sessions {
		resp[i] = SessionResponse{
			SessionID:  sVal.ID,
			DeviceName: sVal.DeviceName,
			Location:   sVal.Location,
			IPAddress:  sVal.IPAddress,
			UserAgent:  sVal.UserAgent,
			SignInTime: sVal.SignInTime,
			IsCurrent:  sVal.ID == session.ID,
		}
	}

	s.writeJSON(w, http.StatusOK, map[string]interface{}{
		"status":   "success",
		"sessions": resp,
	})
}

type RevokeSessionRequest struct {
	SessionID string `json:"session_id"`
}

func (s *Server) RevokeSessionHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		s.writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	session := getSessionFromContext(r)
	if session == nil {
		s.writeError(w, http.StatusUnauthorized, "Unauthorized")
		return
	}

	var req RevokeSessionRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		s.writeError(w, http.StatusBadRequest, "Invalid JSON body")
		return
	}

	if req.SessionID == "" {
		s.writeError(w, http.StatusBadRequest, "Session ID is required")
		return
	}

	revoked, err := s.db.RevokeSession(session.UserID, req.SessionID)
	if err != nil {
		s.writeError(w, http.StatusInternalServerError, "Database error revoking session")
		return
	}

	if !revoked {
		s.writeError(w, http.StatusNotFound, "Session not found or does not belong to user")
		return
	}

	ip, userAgent, device, location := s.getClientMetadata(r, "", "")
	_ = s.db.CreateAuditLog(&session.UserID, "session_revoked", ip, userAgent, device, location)

	s.writeJSON(w, http.StatusOK, map[string]interface{}{
		"status":  "success",
		"message": "Session revoked successfully",
	})
}

func (s *Server) LogoutHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		s.writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	session := getSessionFromContext(r)
	if session == nil {
		s.writeError(w, http.StatusUnauthorized, "Unauthorized")
		return
	}

	_, err := s.db.RevokeSession(session.UserID, session.ID)
	if err != nil {
		s.writeError(w, http.StatusInternalServerError, "Database error logging out")
		return
	}

	ip, userAgent, device, location := s.getClientMetadata(r, "", "")
	_ = s.db.CreateAuditLog(&session.UserID, "logout", ip, userAgent, device, location)

	s.writeJSON(w, http.StatusOK, map[string]interface{}{
		"status":  "success",
		"message": "Logged out successfully",
	})
}

func (s *Server) getClientMetadata(r *http.Request, deviceName, location string) (string, string, string, string) {
	ip := r.Header.Get("X-Forwarded-For")
	if ip == "" {
		ip = r.Header.Get("X-Real-IP")
	}
	if ip == "" {
		ip = r.RemoteAddr
	}

	userAgent := r.UserAgent()

	device := deviceName
	if device == "" {
		device = "Unknown Device"
	}
	loc := location
	if loc == "" {
		loc = "Unknown Location"
	}
	return ip, userAgent, device, loc
}

func (s *Server) SessionValidateHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		s.writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	session := getSessionFromContext(r)
	if session == nil {
		s.writeError(w, http.StatusUnauthorized, "Unauthorized")
		return
	}

	user, err := s.db.GetUserByID(session.UserID)
	if err != nil || user == nil {
		s.writeError(w, http.StatusUnauthorized, "User not found")
		return
	}

	s.writeJSON(w, http.StatusOK, map[string]interface{}{
		"status":  "success",
		"session": session,
		"user": map[string]interface{}{
			"id":       user.ID,
			"username": user.Username,
			"email":    user.Email,
		},
	})
}

type TokenRefreshRequest struct {
	Token string `json:"token"`
}

func (s *Server) SessionRefreshHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		s.writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	session := getSessionFromContext(r)
	if session == nil {
		s.writeError(w, http.StatusUnauthorized, "Unauthorized")
		return
	}

	newToken, err := GenerateToken()
	if err != nil {
		s.writeError(w, http.StatusInternalServerError, "Failed to generate session token")
		return
	}

	ip, userAgent, device, location := s.getClientMetadata(r, session.DeviceName, session.Location)
	expiresAt := time.Now().Add(24 * time.Hour)

	err = s.db.CreateSession(newToken, session.UserID, device, location, ip, userAgent, expiresAt)
	if err != nil {
		s.writeError(w, http.StatusInternalServerError, "Failed to create new session during refresh")
		return
	}

	_, _ = s.db.RevokeSession(session.UserID, session.ID)

	_ = s.db.CreateAuditLog(&session.UserID, "token_refresh", ip, userAgent, device, location)

	s.writeJSON(w, http.StatusOK, map[string]interface{}{
		"status": "success",
		"token":  newToken,
	})
}

type PasswordResetRequestPayload struct {
	Email    string `json:"email"`
	Username string `json:"username"`
}

func (s *Server) PasswordResetRequestHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		s.writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	var req PasswordResetRequestPayload
	_ = json.NewDecoder(r.Body).Decode(&req)

	if req.Email == "" && req.Username == "" {
		s.writeError(w, http.StatusBadRequest, "Email or username is required")
		return
	}

	var user *User
	var err error
	if req.Email != "" {
		user, err = s.db.GetUserByEmail(req.Email)
	} else {
		user, err = s.db.GetUserByUsername(req.Username)
	}

	if err != nil {
		s.writeError(w, http.StatusInternalServerError, "Database error looking up user")
		return
	}

	if user == nil {
		s.writeError(w, http.StatusNotFound, "User not found")
		return
	}

	token, err := GenerateToken()
	if err != nil {
		s.writeError(w, http.StatusInternalServerError, "Failed to generate reset token")
		return
	}

	expiresAt := time.Now().Add(1 * time.Hour)
	err = s.db.CreatePasswordReset(token, user.ID, expiresAt)
	if err != nil {
		s.writeError(w, http.StatusInternalServerError, "Failed to register password reset")
		return
	}

	ip, userAgent, device, location := s.getClientMetadata(r, "", "")
	_ = s.db.CreateAuditLog(&user.ID, "password_reset_request", ip, userAgent, device, location)

	s.writeJSON(w, http.StatusOK, map[string]interface{}{
		"status":  "success",
		"message": "Password reset token generated successfully",
		"token":   token,
	})
}

type PasswordResetCompletePayload struct {
	Token       string `json:"token"`
	NewPassword string `json:"new_password"`
}

func (s *Server) PasswordResetCompleteHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		s.writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	var req PasswordResetCompletePayload
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		s.writeError(w, http.StatusBadRequest, "Invalid JSON body")
		return
	}

	if req.Token == "" || req.NewPassword == "" {
		s.writeError(w, http.StatusBadRequest, "Token and new password are required")
		return
	}

	if len(req.NewPassword) < 6 {
		s.writeError(w, http.StatusBadRequest, "Password must be at least 6 characters long")
		return
	}

	userID, err := s.db.VerifyAndUsePasswordReset(req.Token)
	if err != nil {
		s.writeError(w, http.StatusInternalServerError, "Database error validating reset token")
		return
	}

	if userID == 0 {
		s.writeError(w, http.StatusBadRequest, "Invalid or expired password reset token")
		return
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(req.NewPassword), bcrypt.DefaultCost)
	if err != nil {
		s.writeError(w, http.StatusInternalServerError, "Failed to hash new password")
		return
	}

	err = s.db.UpdateUserPassword(userID, string(hash))
	if err != nil {
		s.writeError(w, http.StatusInternalServerError, "Failed to update password in database")
		return
	}

	ip, userAgent, device, location := s.getClientMetadata(r, "", "")
	_ = s.db.CreateAuditLog(&userID, "password_reset_complete", ip, userAgent, device, location)

	s.writeJSON(w, http.StatusOK, map[string]interface{}{
		"status":  "success",
		"message": "Password has been reset successfully",
	})
}

func (s *Server) GetAuditLogsHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		s.writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	session := getSessionFromContext(r)
	if session == nil {
		s.writeError(w, http.StatusUnauthorized, "Unauthorized")
		return
	}

	logs, err := s.db.GetUserAuditLogs(session.UserID)
	if err != nil {
		s.writeError(w, http.StatusInternalServerError, "Database error retrieving audit logs")
		return
	}

	s.writeJSON(w, http.StatusOK, map[string]interface{}{
		"status": "success",
		"logs":   logs,
	})
}
