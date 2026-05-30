package db

import "database/sql"

func InitSchema(db *sql.DB) error {
	query := `
	CREATE TABLE IF NOT EXISTS scripts (
		id INT AUTO_INCREMENT PRIMARY KEY,
		name VARCHAR(255) NOT NULL,
		content TEXT NOT NULL,
		parameters JSON,
		execution_permissions VARCHAR(255),
		created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
	);
	`
	_, err := db.Exec(query)
	return err
}
