package identity

import (
	"crypto/sha256"
	"database/sql"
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

	// For SQLite, limit the connection pool to 1 to prevent "database is locked" errors
	// and ensure in-memory (:memory:) databases share the exact same database.
	sqlDB.SetMaxOpenConns(1)

	// Enforce foreign key constraints and set busy timeout in sqlite
	if _, err := sqlDB.Exec("PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;"); err != nil {
		sqlDB.Close()
		return nil, fmt.Errorf("failed to enable foreign keys/busy timeout: %w", err)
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

	backupCodesIndex := `
	CREATE INDEX IF NOT EXISTS idx_backup_codes_user_fast ON backup_codes(user_id, fast_hash);`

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

	queries := []string{usersTable, backupCodesTable, backupCodesIndex, sessionsTable, mfaChallengesTable}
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

// SaveBackupCodes saves multiple backup codes for a user in the new indexed format.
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

	stmt, err := tx.Prepare(`INSERT INTO backup_codes (user_id, code, fast_hash, slow_hash, used) VALUES (?, ?, ?, ?, 0)`)
	if err != nil {
		return err
	}
	defer stmt.Close()

	for _, code := range codes {
		fHash := fastHash(code)
		sHash, err := slowHash(code)
		if err != nil {
			return err
		}
		// For security, do not store plaintext code in the code column for new backup codes
		if _, err := stmt.Exec(userID, "", fHash, sHash); err != nil {
			return err
		}
	}

	return tx.Commit()
}

// UseBackupCode verifies if a backup code is valid and marks it used.
func (db *DB) UseBackupCode(userID int64, code string) (bool, error) {
	fHash := fastHash(code)

	// Step 1: Query for indexed backup code using fast_hash
	row := db.QueryRow(`
		SELECT id, coalesce(slow_hash, '') FROM backup_codes
		WHERE user_id = ? AND fast_hash = ? AND used = 0
		LIMIT 1
	`, userID, fHash)

	var id int64
	var sHash string
	err := row.Scan(&id, &sHash)
	if err == nil {
		// Found indexed backup code!
		// Perform a single slow cryptographic validation check (bcrypt)
		err = bcrypt.CompareHashAndPassword([]byte(sHash), []byte(code))
		if err != nil {
			return false, nil // Cryptographic check failed
		}

		// Mark it as used
		_, err = db.Exec(`UPDATE backup_codes SET used = 1 WHERE id = ?`, id)
		if err != nil {
			return false, err
		}
		return true, nil
	}

	if !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}

	// Step 2: No indexed backup code found. Fall back to legacy unindexed codes.
	// Only fall back to sequential verification if the user exists/is an active account.
	rows, err := db.Query(`
		SELECT id, code FROM backup_codes
		WHERE user_id = ? AND used = 0 AND code != '' AND (fast_hash IS NULL OR fast_hash = '')
	`, userID)
	if err != nil {
		return false, err
	}
	defer rows.Close()

	type legacyCode struct {
		id   int64
		code string
	}
	var legacyCodes []legacyCode
	for rows.Next() {
		var lc legacyCode
		if err := rows.Scan(&lc.id, &lc.code); err == nil {
			legacyCodes = append(legacyCodes, lc)
		}
	}
	rows.Close()

	// Perform sequential fallback verification
	for _, lc := range legacyCodes {
		if lc.code == code {
			// Found a legacy match! Mark it as used
			_, err = db.Exec(`UPDATE backup_codes SET used = 1 WHERE id = ?`, lc.id)
			if err != nil {
				return false, err
			}

			// Trigger a background upgrade of the user's remaining codes
			go func() {
				_ = db.MigrateLegacyBackupCodes(userID)
			}()

			return true, nil
		}
	}

	return false, nil
}

// MigrateLegacyBackupCodes migrates a user's remaining legacy backup codes to the indexed format.
func (db *DB) MigrateLegacyBackupCodes(userID int64) error {
	rows, err := db.Query(`
		SELECT id, code FROM backup_codes
		WHERE user_id = ? AND used = 0 AND code != '' AND (fast_hash IS NULL OR fast_hash = '')
	`, userID)
	if err != nil {
		return err
	}
	defer rows.Close()

	type legacyCode struct {
		id   int64
		code string
	}
	var legacyCodes []legacyCode
	for rows.Next() {
		var lc legacyCode
		if err := rows.Scan(&lc.id, &lc.code); err == nil {
			legacyCodes = append(legacyCodes, lc)
		}
	}
	rows.Close()

	for _, lc := range legacyCodes {
		fHash := fastHash(lc.code)
		sHash, err := slowHash(lc.code)
		if err != nil {
			continue
		}

		_, _ = db.Exec(`
			UPDATE backup_codes
			SET fast_hash = ?, slow_hash = ?, code = ''
			WHERE id = ?
		`, fHash, sHash, lc.id)
	}

	return nil
}

func fastHash(code string) string {
	h := sha256.Sum256([]byte(code))
	return fmt.Sprintf("%x", h)
}

func slowHash(code string) (string, error) {
	hash, err := bcrypt.GenerateFromPassword([]byte(code), bcrypt.DefaultCost)
	if err != nil {
		return "", err
	}
	return string(hash), nil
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
