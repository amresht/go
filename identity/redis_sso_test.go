package identity

import (
	"encoding/json"
	"testing"
	"time"
)

func TestParseRedisSessionFastifyCompatibility(t *testing.T) {
	// Test case 1: Fastify-style camelCase with string/numeric userID
	fastifyCamelJSON := `{
		"sessionId": "fastify-session-token-123",
		"userId": "987654321012345",
		"device": "Fastify Web Client",
		"ip": "192.168.1.50",
		"userAgent": "Mozilla/5.0",
		"expiresAt": "2026-08-07T10:00:00Z"
	}`

	session, err := parseRedisSession([]byte(fastifyCamelJSON))
	if err != nil {
		t.Fatalf("Failed to parse Fastify camelCase session JSON: %v", err)
	}

	if session.ID != "fastify-session-token-123" {
		t.Errorf("Expected session ID 'fastify-session-token-123', got '%s'", session.ID)
	}

	if session.UserID != 987654321012345 {
		t.Errorf("Expected user ID 987654321012345, got %d", session.UserID)
	}

	if session.DeviceName != "Fastify Web Client" {
		t.Errorf("Expected device name 'Fastify Web Client', got '%s'", session.DeviceName)
	}

	if session.IPAddress != "192.168.1.50" {
		t.Errorf("Expected IP '192.168.1.50', got '%s'", session.IPAddress)
	}

	if session.UserAgent != "Mozilla/5.0" {
		t.Errorf("Expected User Agent 'Mozilla/5.0', got '%s'", session.UserAgent)
	}

	expectedTime, _ := time.Parse(time.RFC3339, "2026-08-07T10:00:00Z")
	if !session.ExpiresAt.Equal(expectedTime) {
		t.Errorf("Expected expiresAt %v, got %v", expectedTime, session.ExpiresAt)
	}

	// Test case 2: Go-style snake_case with numeric user_id and alternative date-time formats
	goSnakeJSON := `{
		"session_id": "go-session-token-555",
		"user_id": 12345678901234,
		"device_name": "Go Client",
		"ip_address": "10.0.0.1",
		"user_agent": "Go-http-client/1.1",
		"expires_at": "2026-08-07 10:00:00"
	}`

	session2, err := parseRedisSession([]byte(goSnakeJSON))
	if err != nil {
		t.Fatalf("Failed to parse Go snake_case session JSON: %v", err)
	}

	if session2.ID != "go-session-token-555" {
		t.Errorf("Expected session ID 'go-session-token-555', got '%s'", session2.ID)
	}

	if session2.UserID != 12345678901234 {
		t.Errorf("Expected user ID 12345678901234, got %d", session2.UserID)
	}

	if session2.DeviceName != "Go Client" {
		t.Errorf("Expected device name 'Go Client', got '%s'", session2.DeviceName)
	}

	if session2.IPAddress != "10.0.0.1" {
		t.Errorf("Expected IP '10.0.0.1', got '%s'", session2.IPAddress)
	}

	expectedTime2, _ := time.Parse("2006-01-02 15:04:05", "2026-08-07 10:00:00")
	if !session2.ExpiresAt.Equal(expectedTime2) {
		t.Errorf("Expected expiresAt %v, got %v", expectedTime2, session2.ExpiresAt)
	}
}

func TestRedisSessionMarshallingRoundTrip(t *testing.T) {
	s := Session{
		ID:         "some-token",
		UserID:     18446744073709551615, // Max uint64 to test large user ID format support
		DeviceName: "Test Device",
		Location:   "Test Location",
		IPAddress:  "127.0.0.1",
		UserAgent:  "Test UA",
		SignInTime: time.Now().Truncate(time.Second),
		ExpiresAt:  time.Now().Add(24 * time.Hour).Truncate(time.Second),
	}

	data, err := json.Marshal(s)
	if err != nil {
		t.Fatalf("Failed to marshal Session struct: %v", err)
	}

	parsed, err := parseRedisSession(data)
	if err != nil {
		t.Fatalf("Failed to parse marshalled Session data: %v", err)
	}

	if parsed.ID != s.ID || parsed.UserID != s.UserID || parsed.DeviceName != s.DeviceName || parsed.Location != s.Location || parsed.IPAddress != s.IPAddress || parsed.UserAgent != s.UserAgent {
		t.Errorf("Round-trip session data mismatch. Sent: %+v, Parsed: %+v", s, parsed)
	}
}
