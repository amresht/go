package identity

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"golang.org/x/crypto/bcrypt"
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
		fast_hash TEXT,
		slow_hash TEXT,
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

	// Migrate existing database schemas if columns are missing
	_, _ = db.Exec("ALTER TABLE backup_codes ADD COLUMN fast_hash TEXT;")
	_, _ = db.Exec("ALTER TABLE backup_codes ADD COLUMN slow_hash TEXT;")

	// Create index on fast_hash
	if _, err := db.Exec("CREATE INDEX IF NOT EXISTS idx_backup_codes_fast_hash ON backup_codes(fast_hash);"); err != nil {
		return fmt.Errorf("failed to create index on backup_codes: %w", err)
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

	stmt, err := tx.Prepare(`INSERT INTO backup_codes (user_id, code, fast_hash, slow_hash, used) VALUES (?, '', ?, ?, 0)`)
	if err != nil {
		return err
	}
	defer stmt.Close()

	for _, code := range codes {
		fastHash := computeFastHash(code)
		slowHashBytes, err := bcrypt.GenerateFromPassword([]byte(code), bcrypt.DefaultCost)
		if err != nil {
			return err
		}
		slowHash := string(slowHashBytes)

		if _, err := stmt.Exec(userID, fastHash, slowHash); err != nil {
			return err
		}
	}

	return tx.Commit()
}

func computeFastHash(code string) string {
	h := sha256.Sum256([]byte(code))
	return hex.EncodeToString(h[:])
}

// UseBackupCode verifies if a backup code is valid and marks it used.
func (db *DB) UseBackupCode(userID int64, code string) (bool, error) {
	// 1. Step A: Fast Indexed Lookup
	inputFastHash := computeFastHash(code)

	var id int64
	var slowHash string
	row := db.QueryRow(`
		SELECT id, slow_hash FROM backup_codes
		WHERE user_id = ? AND fast_hash = ? AND used = 0
		LIMIT 1
	`, userID, inputFastHash)

	err := row.Scan(&id, &slowHash)
	if err == nil {
		// Found in fast index. Perform slow cryptographic validation.
		if slowHash == "" {
			return false, nil
		}

		err = bcrypt.CompareHashAndPassword([]byte(slowHash), []byte(code))
		if err != nil {
			return false, nil
		}

		// Validation succeeds: mark as used
		_, err = db.Exec(`UPDATE backup_codes SET used = 1 WHERE id = ?`, id)
		if err != nil {
			return false, err
		}
		return true, nil
	} else if !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}

	// 2. Step B: Fallback to Legacy Unindexed Codes
	// Query active legacy (unindexed) codes for this user
	rows, err := db.Query(`
		SELECT id, code FROM backup_codes
		WHERE user_id = ? AND (fast_hash IS NULL OR fast_hash = '') AND used = 0
	`, userID)
	if err != nil {
		return false, err
	}
	defer rows.Close()

	var legacyMatchID int64
	type legacyCodeRecord struct {
		id   int64
		code string
	}
	var legacyCodes []legacyCodeRecord

	for rows.Next() {
		var r legacyCodeRecord
		if err := rows.Scan(&r.id, &r.code); err != nil {
			return false, err
		}
		legacyCodes = append(legacyCodes, r)
	}
	rows.Close()

	for _, r := range legacyCodes {
		if r.code == code {
			legacyMatchID = r.id
			break
		}
	}

	if legacyMatchID > 0 {
		// Mark legacy code as used
		_, err = db.Exec(`UPDATE backup_codes SET used = 1 WHERE id = ?`, legacyMatchID)
		if err != nil {
			return false, err
		}

		// Automatic Migration: Migrate remaining legacy codes
		remRows, err := db.Query(`
			SELECT id, code FROM backup_codes
			WHERE user_id = ? AND (fast_hash IS NULL OR fast_hash = '') AND used = 0
		`, userID)
		if err == nil {
			var remaining []legacyCodeRecord
			for remRows.Next() {
				var r legacyCodeRecord
				if err := remRows.Scan(&r.id, &r.code); err == nil {
					remaining = append(remaining, r)
				}
			}
			remRows.Close()

			tx, err := db.Begin()
			if err == nil {
				defer tx.Rollback()
				stmt, err := tx.Prepare(`UPDATE backup_codes SET fast_hash = ?, slow_hash = ?, code = '' WHERE id = ?`)
				if err == nil {
					defer stmt.Close()
					for _, r := range remaining {
						fh := computeFastHash(r.code)
						shBytes, err := bcrypt.GenerateFromPassword([]byte(r.code), bcrypt.DefaultCost)
						if err == nil {
							_, _ = stmt.Exec(fh, string(shBytes), r.id)
						}
					}
					_ = tx.Commit()
				}
			}
		}

		return true, nil
	}

	// 3. Step C: Not Found
	return false, nil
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
