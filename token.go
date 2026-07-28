package main

import (
	"time"

	"github.com/golang-jwt/jwt/v4"
)

type TokenService struct {
	secretKey []byte
}

func NewTokenService(secret string) *TokenService {
	if secret == "" {
		secret = "default-fallback-super-secret-key-12345"
	}
	return &TokenService{
		secretKey: []byte(secret),
	}
}

func (s *TokenService) GenerateToken(username string) (string, error) {
	claims := jwt.MapClaims{
		"sub": username,
		"iat": time.Now().Unix(),
		"exp": time.Now().Add(time.Hour * 24).Unix(),
	}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	return token.SignedString(s.secretKey)
}
