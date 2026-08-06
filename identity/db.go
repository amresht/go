package identity

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"strconv"
	"time"

	_ "github.com/go-sql-driver/mysql"
	"github.com/redis/go-redis/v9"
	_ "modernc.org/sqlite"
)

type DB struct {
	*sql.DB
	redisClient   *redis.Client
	isRedisActive bool
}

type User struct {
	ID           uint64
	Username     string
	Email        string
	PasswordHash string
	MFAEnabled   bool
	MFASecret    *string
	MFAType      *string
	CreatedAt    time.Time
}

type Session struct {
	ID         string    `json:"session_id"`
	UserID     uint64    `json:"user_id"`
	DeviceName string    `json:"device_name"`
	Location   string    `json:"location"`
	IPAddress  string    `json:"ip_address"`
	UserAgent  string    `json:"user_agent"`
	SignInTime time.Time `json:"sign_in_time"`
	ExpiresAt  time.Time `json:"expires_at"`
}

type MFAChallenge struct {
	Token     string
	UserID    uint64
	ExpiresAt time.Time
}

func InitDB(dbPath string) (*DB, error) {
	if dbPath == ":memory:" {
		sqlDB, err := sql.Open("sqlite", dbPath)
		if err != nil {
			return nil, fmt.Errorf("failed to open sqlite database: %w", err)
		}

		// Enforce foreign key constraints in sqlite
		if _, err := sqlDB.Exec("PRAGMA foreign_keys = ON;"); err != nil {
			sqlDB.Close()
			return nil, fmt.Errorf("failed to enable foreign keys: %w", err)
		}

		db := &DB{DB: sqlDB}
		if err := db.createTablesSQLite(); err != nil {
			sqlDB.Close()
			return nil, fmt.Errorf("failed to create sqlite tables: %w", err)
		}
		db.initRedis()
		return db, nil
	}

	// Use MariaDB / MySQL!
	username := os.Getenv("DB_USERNAME")
	if username == "" {
		username = "appuser_prod"
	}
	password := os.Getenv("DB_PASSWORD")
	serverIP := os.Getenv("DB_SERVER_IP")
	serverFQDN := os.Getenv("DB_SERVER_FQDN")

	host := serverIP
	if host == "" {
		host = serverFQDN
	}
	if host == "" {
		host = "localhost"
	}

	port := os.Getenv("DB_PORT")
	if port == "" {
		port = "3306"
	}

	dbName := os.Getenv("DB_NAME")
	if dbName == "" {
		dbName = os.Getenv("DB_DATABASE")
	}
	if dbName == "" {
		dbName = "identity"
	}

	timeout := os.Getenv("DB_TIMEOUT")
	if timeout == "" {
		timeout = "1000"
	}

	dsn := fmt.Sprintf("%s:%s@tcp(%s:%s)/%s?parseTime=true&timeout=%sms", username, password, host, port, dbName, timeout)

	log.Printf("Connecting to MariaDB database at %s:%s (DB: %s)...", host, port, dbName)
	sqlDB, err := sql.Open("mysql", dsn)
	if err != nil {
		return nil, fmt.Errorf("failed to open mysql database: %w", err)
	}

	// Set connection pool parameters to be safe
	sqlDB.SetConnMaxLifetime(time.Minute * 3)
	sqlDB.SetMaxOpenConns(10)
	sqlDB.SetMaxIdleConns(10)

	db := &DB{DB: sqlDB}
	if err := db.createTablesMariaDB(); err != nil {
		sqlDB.Close()
		return nil, fmt.Errorf("failed to create mariadb tables: %w", err)
	}

	db.initRedis()
	return db, nil
}

func (db *DB) initRedis() {
	redisURL := os.Getenv("REDIS_URL")
	redisHost := os.Getenv("REDIS_HOST")
	redisPort := os.Getenv("REDIS_PORT")
	if redisPort == "" {
		redisPort = "6379"
	}

	var opt *redis.Options
	if redisURL != "" {
		var err error
		opt, err = redis.ParseURL(redisURL)
		if err != nil {
			log.Printf("Failed to parse REDIS_URL: %v", err)
		}
	}

	if opt == nil {
		host := redisHost
		if host == "" {
			host = "localhost"
		}
		opt = &redis.Options{
			Addr:        fmt.Sprintf("%s:%s", host, redisPort),
			DialTimeout: 200 * time.Millisecond,
			ReadTimeout: 50 * time.Millisecond,
		}
	}

	db.redisClient = redis.NewClient(opt)

	// Ping with a short timeout
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	_, err := db.redisClient.Ping(ctx).Result()
	if err == nil {
		db.isRedisActive = true
		log.Println("Successfully connected to Redis shared session cache")
	} else {
		db.isRedisActive = false
		log.Printf("Redis is not available: %v. Using database-only mode.", err)
	}
}

func (db *DB) createTablesSQLite() error {
	usersTable := `
	CREATE TABLE IF NOT EXISTS users (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		username TEXT UNIQUE NOT NULL,
		email TEXT UNIQUE NOT NULL,
		password_hash TEXT NOT NULL,
		mfa_enabled INTEGER NOT NULL DEFAULT 0,
		mfa_secret TEXT,
		mfa_type TEXT,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP
	);`

	backupCodesTable := `
	CREATE TABLE IF NOT EXISTS backup_codes (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		user_id INTEGER NOT NULL,
		code TEXT NOT NULL,
		used INTEGER NOT NULL DEFAULT 0,
		FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
	);`

	sessionsTable := `
	CREATE TABLE IF NOT EXISTS sessions (
		id TEXT PRIMARY KEY,
		user_id INTEGER NOT NULL,
		device_name TEXT,
		location TEXT,
		ip_address TEXT,
		user_agent TEXT,
		sign_in_time DATETIME DEFAULT CURRENT_TIMESTAMP,
		expires_at DATETIME NOT NULL,
		FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
	);`

	mfaChallengesTable := `
	CREATE TABLE IF NOT EXISTS mfa_challenges (
		token TEXT PRIMARY KEY,
		user_id INTEGER NOT NULL,
		expires_at DATETIME NOT NULL,
		FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
	);`

	queries := []string{usersTable, backupCodesTable, sessionsTable, mfaChallengesTable}
	for _, q := range queries {
		if _, err := db.Exec(q); err != nil {
			return err
		}
	}
	return nil
}

func (db *DB) createTablesMariaDB() error {
	usersTable := `
	CREATE TABLE IF NOT EXISTS users (
		id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
		username VARCHAR(255) UNIQUE NOT NULL,
		email VARCHAR(255) UNIQUE NOT NULL,
		password_hash VARCHAR(255) NOT NULL,
		mfa_enabled TINYINT NOT NULL DEFAULT 0,
		mfa_secret VARCHAR(255),
		mfa_type VARCHAR(50),
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP
	);`

	backupCodesTable := `
	CREATE TABLE IF NOT EXISTS backup_codes (
		id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
		user_id BIGINT UNSIGNED NOT NULL,
		code VARCHAR(255) NOT NULL,
		used TINYINT NOT NULL DEFAULT 0,
		FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
	);`

	sessionsTable := `
	CREATE TABLE IF NOT EXISTS sessions (
		id VARCHAR(255) PRIMARY KEY,
		user_id BIGINT UNSIGNED NOT NULL,
		device_name VARCHAR(255),
		location VARCHAR(255),
		ip_address VARCHAR(255),
		user_agent VARCHAR(255),
		sign_in_time DATETIME DEFAULT CURRENT_TIMESTAMP,
		expires_at DATETIME NOT NULL,
		FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
	);`

	mfaChallengesTable := `
	CREATE TABLE IF NOT EXISTS mfa_challenges (
		token VARCHAR(255) PRIMARY KEY,
		user_id BIGINT UNSIGNED NOT NULL,
		expires_at DATETIME NOT NULL,
		FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
	);`

	queries := []string{usersTable, backupCodesTable, sessionsTable, mfaChallengesTable}
	for _, q := range queries {
		if _, err := db.Exec(q); err != nil {
			return err
		}
	}
	return nil
}

// CreateUser inserts a new user.
func (db *DB) CreateUser(username, email, passwordHash string) (uint64, error) {
	res, err := db.Exec(`
		INSERT INTO users (username, email, password_hash)
		VALUES (?, ?, ?)
	`, username, email, passwordHash)
	if err != nil {
		return 0, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, err
	}
	return uint64(id), nil
}

// GetUserByID gets a user by ID.
func (db *DB) GetUserByID(id uint64) (*User, error) {
	row := db.QueryRow(`
		SELECT id, username, email, password_hash, mfa_enabled, mfa_secret, mfa_type, created_at
		FROM users WHERE id = ?
	`, id)

	var u User
	var mfaEnabledInt int
	err := row.Scan(&u.ID, &u.Username, &u.Email, &u.PasswordHash, &mfaEnabledInt, &u.MFASecret, &u.MFAType, &u.CreatedAt)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	u.MFAEnabled = mfaEnabledInt == 1
	return &u, nil
}

// GetUserByUsername gets a user by username.
func (db *DB) GetUserByUsername(username string) (*User, error) {
	row := db.QueryRow(`
		SELECT id, username, email, password_hash, mfa_enabled, mfa_secret, mfa_type, created_at
		FROM users WHERE username = ?
	`, username)

	var u User
	var mfaEnabledInt int
	err := row.Scan(&u.ID, &u.Username, &u.Email, &u.PasswordHash, &mfaEnabledInt, &u.MFASecret, &u.MFAType, &u.CreatedAt)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	u.MFAEnabled = mfaEnabledInt == 1
	return &u, nil
}

// GetUserByEmail gets a user by email.
func (db *DB) GetUserByEmail(email string) (*User, error) {
	row := db.QueryRow(`
		SELECT id, username, email, password_hash, mfa_enabled, mfa_secret, mfa_type, created_at
		FROM users WHERE email = ?
	`, email)

	var u User
	var mfaEnabledInt int
	err := row.Scan(&u.ID, &u.Username, &u.Email, &u.PasswordHash, &mfaEnabledInt, &u.MFASecret, &u.MFAType, &u.CreatedAt)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	u.MFAEnabled = mfaEnabledInt == 1
	return &u, nil
}

// UpdateUserMFA updates the MFA configuration for a user.
func (db *DB) UpdateUserMFA(userID uint64, enabled bool, secret, mfaType string) error {
	mfaEnabledInt := 0
	if enabled {
		mfaEnabledInt = 1
	}
	_, err := db.Exec(`
		UPDATE users
		SET mfa_enabled = ?, mfa_secret = ?, mfa_type = ?
		WHERE id = ?
	`, mfaEnabledInt, secret, mfaType, userID)
	return err
}

// SaveBackupCodes saves multiple backup codes for a user.
func (db *DB) SaveBackupCodes(userID uint64, codes []string) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	// Delete old backup codes
	_, err = tx.Exec(`DELETE FROM backup_codes WHERE user_id = ?`, userID)
	if err != nil {
		return err
	}

	stmt, err := tx.Prepare(`INSERT INTO backup_codes (user_id, code, used) VALUES (?, ?, 0)`)
	if err != nil {
		return err
	}
	defer stmt.Close()

	for _, code := range codes {
		if _, err := stmt.Exec(userID, code); err != nil {
			return err
		}
	}

	return tx.Commit()
}

// UseBackupCode verifies if a backup code is valid and marks it used.
func (db *DB) UseBackupCode(userID uint64, code string) (bool, error) {
	row := db.QueryRow(`
		SELECT id FROM backup_codes
		WHERE user_id = ? AND code = ? AND used = 0
		LIMIT 1
	`, userID, code)

	var id uint64
	err := row.Scan(&id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		return false, err
	}

	_, err = db.Exec(`UPDATE backup_codes SET used = 1 WHERE id = ?`, id)
	if err != nil {
		return false, err
	}

	return true, nil
}

// CreateSession creates a session.
func (db *DB) CreateSession(id string, userID uint64, device, location, ip, userAgent string, expiresAt time.Time) error {
	_, err := db.Exec(`
		INSERT INTO sessions (id, user_id, device_name, location, ip_address, user_agent, expires_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
	`, id, userID, device, location, ip, userAgent, expiresAt)
	if err != nil {
		return err
	}

	if db.isRedisActive {
		s := Session{
			ID:         id,
			UserID:     userID,
			DeviceName: device,
			Location:   location,
			IPAddress:  ip,
			UserAgent:  userAgent,
			SignInTime: time.Now(),
			ExpiresAt:  expiresAt,
		}
		data, err := json.Marshal(s)
		if err == nil {
			ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
			defer cancel()

			ttl := time.Until(expiresAt)
			if ttl > 0 {
				db.redisClient.Set(ctx, "session:"+id, data, ttl)
				db.redisClient.Set(ctx, "sess:"+id, data, ttl)
				db.redisClient.Set(ctx, id, data, ttl)
			}
		}
	}
	return nil
}

// GetSession gets an unexpired session by ID.
func (db *DB) GetSession(id string) (*Session, error) {
	if db.isRedisActive {
		ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
		defer cancel()

		keys := []string{"session:" + id, "sess:" + id, id}
		for _, key := range keys {
			val, err := db.redisClient.Get(ctx, key).Result()
			if err == nil && val != "" {
				s, err := parseRedisSession([]byte(val))
				if err == nil {
					if s.ExpiresAt.After(time.Now()) {
						return s, nil
					}
				}
			}
		}
		return nil, nil
	}

	row := db.QueryRow(`
		SELECT id, user_id, device_name, location, ip_address, user_agent, sign_in_time, expires_at
		FROM sessions
		WHERE id = ? AND expires_at > ?
	`, id, time.Now())

	var s Session
	err := row.Scan(&s.ID, &s.UserID, &s.DeviceName, &s.Location, &s.IPAddress, &s.UserAgent, &s.SignInTime, &s.ExpiresAt)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	return &s, nil
}

// GetUserSessions returns all unexpired active sessions for a user.
func (db *DB) GetUserSessions(userID uint64) ([]Session, error) {
	rows, err := db.Query(`
		SELECT id, user_id, device_name, location, ip_address, user_agent, sign_in_time, expires_at
		FROM sessions
		WHERE user_id = ? AND expires_at > ?
		ORDER BY sign_in_time DESC
	`, userID, time.Now())
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var sessions []Session
	for rows.Next() {
		var s Session
		err := rows.Scan(&s.ID, &s.UserID, &s.DeviceName, &s.Location, &s.IPAddress, &s.UserAgent, &s.SignInTime, &s.ExpiresAt)
		if err != nil {
			return nil, err
		}
		sessions = append(sessions, s)
	}
	return sessions, nil
}

// RevokeSession revokes a specific session.
func (db *DB) RevokeSession(userID uint64, sessionID string) (bool, error) {
	res, err := db.Exec(`
		DELETE FROM sessions
		WHERE id = ? AND user_id = ?
	`, sessionID, userID)
	if err != nil {
		return false, err
	}
	rows, err := res.RowsAffected()
	if err != nil {
		return false, err
	}

	if db.isRedisActive {
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()
		db.redisClient.Del(ctx, "session:"+sessionID, "sess:"+sessionID, sessionID)
	}

	return rows > 0 || db.isRedisActive, nil
}

// CreateMFAChallenge creates a temporary MFA challenge.
func (db *DB) CreateMFAChallenge(token string, userID uint64, expiresAt time.Time) error {
	_, err := db.Exec(`
		INSERT INTO mfa_challenges (token, user_id, expires_at)
		VALUES (?, ?, ?)
	`, token, userID, expiresAt)
	return err
}

// GetMFAChallenge retrieves a valid challenge by token and deletes it.
func (db *DB) GetMFAChallenge(token string) (uint64, error) {
	row := db.QueryRow(`
		SELECT user_id FROM mfa_challenges
		WHERE token = ? AND expires_at > ?
	`, token, time.Now())

	var userID uint64
	err := row.Scan(&userID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, nil
		}
		return 0, err
	}

	// Delete challenge once read
	_, _ = db.Exec(`DELETE FROM mfa_challenges WHERE token = ?`, token)

	return userID, nil
}

// parseRedisSession supports flexible JSON session structures from external services (Fastify/Go)
func parseRedisSession(data []byte) (*Session, error) {
	var m map[string]interface{}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := dec.Decode(&m); err != nil {
		return nil, err
	}

	s := &Session{}

	// ID
	if v, ok := m["session_id"].(string); ok {
		s.ID = v
	} else if v, ok := m["sessionId"].(string); ok {
		s.ID = v
	} else if v, ok := m["id"].(string); ok {
		s.ID = v
	}

	// UserID
	if v, ok := m["user_id"]; ok {
		s.UserID = parseUint64(v)
	} else if v, ok := m["userId"]; ok {
		s.UserID = parseUint64(v)
	}

	// DeviceName
	if v, ok := m["device_name"].(string); ok {
		s.DeviceName = v
	} else if v, ok := m["device"].(string); ok {
		s.DeviceName = v
	}

	// Location
	if v, ok := m["location"].(string); ok {
		s.Location = v
	}

	// IPAddress
	if v, ok := m["ip_address"].(string); ok {
		s.IPAddress = v
	} else if v, ok := m["ip"].(string); ok {
		s.IPAddress = v
	}

	// UserAgent
	if v, ok := m["user_agent"].(string); ok {
		s.UserAgent = v
	} else if v, ok := m["userAgent"].(string); ok {
		s.UserAgent = v
	}

	// SignInTime
	if v, ok := m["sign_in_time"].(string); ok {
		if t, err := time.Parse(time.RFC3339, v); err == nil {
			s.SignInTime = t
		} else if t, err := time.Parse("2006-01-02 15:04:05", v); err == nil {
			s.SignInTime = t
		}
	} else if v, ok := m["signInTime"].(string); ok {
		if t, err := time.Parse(time.RFC3339, v); err == nil {
			s.SignInTime = t
		}
	}

	// ExpiresAt
	if v, ok := m["expires_at"].(string); ok {
		if t, err := time.Parse(time.RFC3339, v); err == nil {
			s.ExpiresAt = t
		} else if t, err := time.Parse("2006-01-02 15:04:05", v); err == nil {
			s.ExpiresAt = t
		}
	} else if v, ok := m["expiresAt"].(string); ok {
		if t, err := time.Parse(time.RFC3339, v); err == nil {
			s.ExpiresAt = t
		}
	}

	return s, nil
}

func parseUint64(v interface{}) uint64 {
	switch val := v.(type) {
	case json.Number:
		if u, err := strconv.ParseUint(val.String(), 10, 64); err == nil {
			return u
		}
		if f, err := val.Float64(); err == nil {
			return uint64(f)
		}
	case float64:
		return uint64(val)
	case int64:
		return uint64(val)
	case int:
		return uint64(val)
	case string:
		var res uint64
		fmt.Sscanf(val, "%d", &res)
		return res
	}
	return 0
}
