package main

import (
	"encoding/json"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
)

type DBConfig struct {
	DbUsername  string `json:"DB_USERNAME"`
	DbPassword  string `json:"DB_PASSWORD"`
	DbTimeout   string `json:"DB_TIMEOUT"`
	DbFqdn      string `json:"DB_SERVER_FQDN"`
	DbIpAddress string `json:"DB_SERVER_IP"`
}

type AppConfig struct {
	AppLogPath string   `json:"APP_LOGPATH"`
	ErrLogPath string   `json:"ERR_LOGPATH"`
	DebugMode  string   `json:"DEBUG_MODE"`
	EnvTag     string   `json:"ENV_TAG"`
	DBConn     DBConfig `json:"DATABASE"`
}

var dbAdapter *DBAdapter
var tokenService *TokenService

func LoadConfig() AppConfig {
	var config AppConfig
	file, err := os.Open("conf.json")
	if err != nil {
		log.Printf("Warning: conf.json not found, using default configs: %v", err)
		return config
	}
	defer file.Close()

	byteValue, err := io.ReadAll(file)
	if err != nil {
		log.Printf("Warning: Failed to read conf.json: %v", err)
		return config
	}

	err = json.Unmarshal(byteValue, &config)
	if err != nil {
		log.Printf("Warning: Failed to parse conf.json: %v", err)
	}
	return config
}

type LoginRequest struct {
	Username string `json:"username"`
	Email    string `json:"email"`
	Password string `json:"password"`
}

type RegisterRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

func handleRegister(w http.ResponseWriter, r *http.Request) {
	var req RegisterRequest
	err := json.NewDecoder(r.Body).Decode(&req)
	if err != nil || req.Username == "" || req.Password == "" {
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(map[string]string{
			"error":   "bad_request",
			"message": "Username and password are required",
		})
		return
	}

	err = dbAdapter.RegisterUser(req.Username, req.Password)
	if err != nil {
		w.WriteHeader(http.StatusConflict)
		json.NewEncoder(w).Encode(map[string]string{
			"error":   "conflict",
			"message": "User already exists or registration failed",
		})
		return
	}

	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(map[string]string{
		"status":  "success",
		"message": "User registered successfully",
	})
}

func handleLogin(w http.ResponseWriter, r *http.Request) {
	var req LoginRequest
	err := json.NewDecoder(r.Body).Decode(&req)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(map[string]string{
			"error":   "bad_request",
			"message": "Invalid JSON request body",
		})
		return
	}

	username := req.Username
	if username == "" {
		username = req.Email
	}

	if username == "" || req.Password == "" {
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(map[string]string{
			"error":   "bad_request",
			"message": "Username/email and password are required",
		})
		return
	}

	ok, err := dbAdapter.AuthenticateUser(username, req.Password)
	if err != nil {
		log.Printf("Authentication error: %v", err)
	}

	if !ok {
		w.WriteHeader(http.StatusUnauthorized)
		json.NewEncoder(w).Encode(map[string]string{
			"error":   "unauthorized",
			"message": "Invalid credentials",
		})
		return
	}

	token, err := tokenService.GenerateToken(username)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		json.NewEncoder(w).Encode(map[string]string{
			"error":   "internal_error",
			"message": "Failed to generate token",
		})
		return
	}

	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(map[string]interface{}{
		"status":        "success",
		"token":         token,
		"session_token": token,
		"username":      username,
	})
}

func handleAll(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	path := r.URL.Path
	method := r.Method

	log.Printf("Request: %s %s", method, path)

	// Route-matching logic
	if strings.Contains(path, "mfa") {
		w.WriteHeader(http.StatusOK)
		json.NewEncoder(w).Encode(map[string]interface{}{
			"status":      "inactive",
			"enabled":     false,
			"mfa_status":  "inactive",
			"message":     "MFA is currently inactive for this release",
		})
		return
	}

	if strings.Contains(path, "device") {
		w.WriteHeader(http.StatusOK)
		json.NewEncoder(w).Encode(map[string]interface{}{
			"status":    "success",
			"message":   "Device registered and tracked successfully (stubbed)",
			"device_id": "stubbed-device-id-placeholder",
		})
		return
	}

	if strings.Contains(path, "register") || strings.Contains(path, "signup") {
		if method == http.MethodPost {
			handleRegister(w, r)
			return
		}
	}

	if strings.Contains(path, "login") || strings.Contains(path, "auth") || strings.Contains(path, "authenticate") {
		if method == http.MethodPost {
			handleLogin(w, r)
			return
		}
	}

	if path == "/health" || path == "/status" || path == "/" {
		w.WriteHeader(http.StatusOK)
		json.NewEncoder(w).Encode(map[string]string{
			"status": "healthy",
			"server": "authentication-server",
		})
		return
	}

	w.WriteHeader(http.StatusNotFound)
	json.NewEncoder(w).Encode(map[string]string{
		"error":   "not_found",
		"message": "Route not found",
	})
}

func main() {
	config := LoadConfig()

	dbAdapter = NewDBAdapter(
		config.DBConn.DbUsername,
		config.DBConn.DbPassword,
		config.DBConn.DbIpAddress,
		config.DBConn.DbFqdn,
	)

	tokenService = NewTokenService("")

	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}

	log.Printf("Authentication server starting on port %s", port)
	http.HandleFunc("/", handleAll)
	log.Fatal(http.ListenAndServe(":"+port, nil))
}
