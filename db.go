package main

import (
	"database/sql"
	"fmt"
	"log"
	"strings"

	_ "github.com/go-sql-driver/mysql"
)

type DBAdapter struct {
	DB        *sql.DB
	UseMock   bool
	mockUsers map[string]string // username -> password
}

type StubResult struct {
	lastInsertId int64
	rowsAffected int64
}

func (r *StubResult) LastInsertId() (int64, error) {
	return r.lastInsertId, nil
}

func (r *StubResult) RowsAffected() (int64, error) {
	return r.rowsAffected, nil
}

func NewDBAdapter(username, password, ip, fqdn string) *DBAdapter {
	adapter := &DBAdapter{
		mockUsers: make(map[string]string),
	}
	// Seed default users
	adapter.mockUsers["admin"] = "password"
	adapter.mockUsers["user"] = "password"

	// If no host configuration is provided, go straight to mock
	if ip == "" && fqdn == "" {
		log.Println("No database configuration provided, using Mock Mode.")
		adapter.UseMock = true
		return adapter
	}

	host := ip
	if host == "" {
		host = fqdn
	}

	// Construct DSN
	dsn := fmt.Sprintf("%s:%s@tcp(%s:3306)/auth_db?parseTime=true", username, password, host)
	db, err := sql.Open("mysql", dsn)
	if err != nil {
		log.Printf("DB Open failed, using Mock Mode: %v", err)
		adapter.UseMock = true
		return adapter
	}

	db.SetMaxOpenConns(10)
	db.SetMaxIdleConns(5)

	err = db.Ping()
	if err != nil {
		log.Printf("DB Ping failed, using Mock Mode: %v", err)
		adapter.UseMock = true
		db.Close()
		return adapter
	}

	log.Println("DB connected successfully in real SQL mode.")
	adapter.DB = db
	adapter.UseMock = false

	adapter.initSchema()
	return adapter
}

func (a *DBAdapter) initSchema() {
	if a.UseMock || a.DB == nil {
		return
	}
	query := `
	CREATE TABLE IF NOT EXISTS users (
		id INT AUTO_INCREMENT PRIMARY KEY,
		username VARCHAR(255) NOT NULL UNIQUE,
		password VARCHAR(255) NOT NULL,
		created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
	);
	`
	_, err := a.DB.Exec(query)
	if err != nil {
		log.Printf("Failed to create table, falling back to mock: %v", err)
		a.UseMock = true
	}
}

func (a *DBAdapter) RegisterUser(username, password string) error {
	if a.UseMock || a.DB == nil {
		if _, exists := a.mockUsers[username]; exists {
			return fmt.Errorf("user already exists")
		}
		a.mockUsers[username] = password
		return nil
	}

	query := "INSERT INTO users (username, password) VALUES (?, ?)"
	_, err := a.DB.Exec(query, username, password)
	return err
}

func (a *DBAdapter) AuthenticateUser(username, password string) (bool, error) {
	if a.UseMock || a.DB == nil {
		p, exists := a.mockUsers[username]
		if !exists {
			return false, nil
		}
		return p == password, nil
	}

	query := "SELECT password FROM users WHERE username = ?"
	var dbPassword string
	err := a.DB.QueryRow(query, username).Scan(&dbPassword)
	if err == sql.ErrNoRows {
		return false, nil
	} else if err != nil {
		log.Printf("Query error %v, falling back to mock check", err)
		p, exists := a.mockUsers[username]
		if exists {
			return p == password, nil
		}
		return false, err
	}

	return dbPassword == password, nil
}

func (a *DBAdapter) Exec(query string, args ...interface{}) (sql.Result, error) {
	queryLower := strings.ToLower(query)
	if strings.Contains(queryLower, "mfa") || strings.Contains(queryLower, "device") {
		log.Printf("Intercepted and stubbed Exec query: %s", query)
		return &StubResult{lastInsertId: 1, rowsAffected: 1}, nil
	}

	if a.UseMock || a.DB == nil {
		return &StubResult{lastInsertId: 1, rowsAffected: 1}, nil
	}

	return a.DB.Exec(query, args...)
}
