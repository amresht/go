package identity

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"strings"
	"time"
)

// GenerateTOTPSecret generates a secure random 16-character base32 secret.
func GenerateTOTPSecret() (string, error) {
	bytes := make([]byte, 10) // 80 bits of entropy
	_, err := rand.Read(bytes)
	if err != nil {
		return "", err
	}
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(bytes), nil
}

// ValidateTOTPCode validates a 6-digit standard TOTP code against a secret within a 30s window.
func ValidateTOTPCode(secret string, code string, timeStep time.Time) bool {
	secret = strings.TrimSpace(secret)
	secret = strings.ToUpper(secret)
	code = strings.TrimSpace(code)

	if len(code) != 6 {
		return false
	}

	// Decode standard base32 secret
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	if err != nil {
		// Try with default padding
		key, err = base32.StdEncoding.DecodeString(secret)
		if err != nil {
			return false
		}
	}

	epochSeconds := timeStep.Unix()
	interval := epochSeconds / 30

	// Check current, previous, and next interval for clock skew tolerance
	for d := -1; d <= 1; d++ {
		testInterval := interval + int64(d)
		buf := make([]byte, 8)
		binary.BigEndian.PutUint64(buf, uint64(testInterval))

		mac := hmac.New(sha1.New, key)
		mac.Write(buf)
		hash := mac.Sum(nil)

		offset := hash[len(hash)-1] & 0xf
		binaryCode := binary.BigEndian.Uint32(hash[offset:offset+4]) & 0x7fffffff
		otp := binaryCode % 1000000

		otpStr := fmt.Sprintf("%06d", otp)
		if otpStr == code {
			return true
		}
	}

	return false
}

// GenerateBackupCodes generates a list of 8 secure random recovery backup codes.
func GenerateBackupCodes() ([]string, error) {
	codes := make([]string, 8)
	for i := 0; i < 8; i++ {
		bytes := make([]byte, 4)
		_, err := rand.Read(bytes)
		if err != nil {
			return nil, err
		}
		codes[i] = fmt.Sprintf("%x", bytes) // 8 hex characters
	}
	return codes, nil
}

// GenerateToken generates a cryptographically secure random token (e.g. session token, MFA challenge).
func GenerateToken() (string, error) {
	bytes := make([]byte, 32)
	_, err := rand.Read(bytes)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", bytes), nil
}
