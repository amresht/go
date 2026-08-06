package identity

import (
	"database/sql"
	"errors"
	"fmt"
	"time"

	_ "modernc.org/sqlite"
)

type DB struct {
	*sql.DB
}

type User struct {
	ID           int64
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
	UserID     int64     `json:"user_id"`
	DeviceName string    `json:"device_name"`
	Location   string    `json:"location"`
	IPAddress  string    `json:"ip_address"`
	UserAgent  string    `json:"user_agent"`
	SignInTime time.Time `json:"sign_in_time"`
	ExpiresAt  time.Time `json:"expires_at"`
}

type MFAChallenge struct {
	Token     string
	UserID    int64
	ExpiresAt time.Time
}

type AuditLog struct {
	ID         int64     `json:"id"`
	UserID     *int64    `json:"user_id,omitempty"`
	EventType  string    `json:"event_type"`
	IPAddress  string    `json:"ip_address"`
	UserAgent  string    `json:"user_agent"`
	DeviceName string    `json:"device_name"`
	Location   string    `json:"location"`
	Timestamp  time.Time `json:"timestamp"`
}

func InitDB(dbPath string) (*DB, error) {
	sqlDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, fmt.Errorf("failed to open sqlite database: %w", err)
	}

	// Enforce foreign key constraints in sqlite
	if _, err := sqlDB.Exec("PRAGMA foreign_keys = ON;"); err != nil {
		sqlDB.Close()
		return nil, fmt.Errorf("failed to enable foreign keys: %w", err)
	}

	db := &DB{sqlDB}
	if err := db.createTables(); err != nil {
		sqlDB.Close()
		return nil, fmt.Errorf("failed to create tables: %w", err)
	}

	return db, nil
}

func (db *DB) createTables() error {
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

	auditLogsTable := `
	CREATE TABLE IF NOT EXISTS audit_logs (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		user_id INTEGER,
		event_type TEXT NOT NULL,
		ip_address TEXT,
		user_agent TEXT,
		device_name TEXT,
		location TEXT,
		timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
		FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
	);`

	passwordResetsTable := `
	CREATE TABLE IF NOT EXISTS password_resets (
		token TEXT PRIMARY KEY,
		user_id INTEGER NOT NULL,
		expires_at DATETIME NOT NULL,
		used INTEGER NOT NULL DEFAULT 0,
		FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
	);`

	queries := []string{usersTable, backupCodesTable, sessionsTable, mfaChallengesTable, auditLogsTable, passwordResetsTable}
	for _, q := range queries {
		if _, err := db.Exec(q); err != nil {
			return err
		}
	}
	return nil
}

// CreateUser inserts a new user.
func (db *DB) CreateUser(username, email, passwordHash string) (int64, error) {
	res, err := db.Exec(`
		INSERT INTO users (username, email, password_hash)
		VALUES (?, ?, ?)
	`, username, email, passwordHash)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// GetUserByID gets a user by ID.
func (db *DB) GetUserByID(id int64) (*User, error) {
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
func (db *DB) UpdateUserMFA(userID int64, enabled bool, secret, mfaType string) error {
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
func (db *DB) SaveBackupCodes(userID int64, codes []string) error {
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
func (db *DB) UseBackupCode(userID int64, code string) (bool, error) {
	row := db.QueryRow(`
		SELECT id FROM backup_codes
		WHERE user_id = ? AND code = ? AND used = 0
		LIMIT 1
	`, userID, code)

	var id int64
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
func (db *DB) CreateSession(id string, userID int64, device, location, ip, userAgent string, expiresAt time.Time) error {
	_, err := db.Exec(`
		INSERT INTO sessions (id, user_id, device_name, location, ip_address, user_agent, expires_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
	`, id, userID, device, location, ip, userAgent, expiresAt)
	return err
}

// GetSession gets an unexpired session by ID.
func (db *DB) GetSession(id string) (*Session, error) {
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
func (db *DB) GetUserSessions(userID int64) ([]Session, error) {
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
func (db *DB) RevokeSession(userID int64, sessionID string) (bool, error) {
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
	return rows > 0, nil
}

// CreateMFAChallenge creates a temporary MFA challenge.
func (db *DB) CreateMFAChallenge(token string, userID int64, expiresAt time.Time) error {
	_, err := db.Exec(`
		INSERT INTO mfa_challenges (token, user_id, expires_at)
		VALUES (?, ?, ?)
	`, token, userID, expiresAt)
	return err
}

// GetMFAChallenge retrieves a valid challenge by token and deletes it.
func (db *DB) GetMFAChallenge(token string) (int64, error) {
	row := db.QueryRow(`
		SELECT user_id FROM mfa_challenges
		WHERE token = ? AND expires_at > ?
	`, token, time.Now())

	var userID int64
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

// CreateAuditLog inserts a new audit log.
func (db *DB) CreateAuditLog(userID *int64, eventType, ip, userAgent, device, location string) error {
	_, err := db.Exec(`
		INSERT INTO audit_logs (user_id, event_type, ip_address, user_agent, device_name, location)
		VALUES (?, ?, ?, ?, ?, ?)
	`, userID, eventType, ip, userAgent, device, location)
	return err
}

// GetUserAuditLogs returns all audit logs for a user.
func (db *DB) GetUserAuditLogs(userID int64) ([]AuditLog, error) {
	rows, err := db.Query(`
		SELECT id, user_id, event_type, ip_address, user_agent, device_name, location, timestamp
		FROM audit_logs
		WHERE user_id = ?
		ORDER BY timestamp DESC
	`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var logs []AuditLog
	for rows.Next() {
		var l AuditLog
		var ts string
		err := rows.Scan(&l.ID, &l.UserID, &l.EventType, &l.IPAddress, &l.UserAgent, &l.DeviceName, &l.Location, &ts)
		if err != nil {
			return nil, err
		}
		// Parse timestamp string to time.Time
		l.Timestamp, _ = time.Parse("2006-01-02T15:04:05Z", ts)
		if l.Timestamp.IsZero() {
			l.Timestamp, _ = time.Parse("2006-01-02 15:04:05", ts)
		}
		logs = append(logs, l)
	}
	return logs, nil
}

// CreatePasswordReset creates a password reset token.
func (db *DB) CreatePasswordReset(token string, userID int64, expiresAt time.Time) error {
	_, err := db.Exec(`
		INSERT INTO password_resets (token, user_id, expires_at)
		VALUES (?, ?, ?)
	`, token, userID, expiresAt)
	return err
}

// VerifyAndUsePasswordReset retrieves the user ID associated with a valid, unused password reset token, and marks it as used.
func (db *DB) VerifyAndUsePasswordReset(token string) (int64, error) {
	row := db.QueryRow(`
		SELECT user_id FROM password_resets
		WHERE token = ? AND expires_at > ? AND used = 0
	`, token, time.Now())

	var userID int64
	err := row.Scan(&userID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, nil
		}
		return 0, err
	}

	_, _ = db.Exec(`UPDATE password_resets SET used = 1 WHERE token = ?`, token)
	return userID, nil
}

// UpdateUserPassword updates the password hash of a user.
func (db *DB) UpdateUserPassword(userID int64, passwordHash string) error {
	_, err := db.Exec(`
		UPDATE users
		SET password_hash = ?
		WHERE id = ?
	`, passwordHash, userID)
	return err
}
