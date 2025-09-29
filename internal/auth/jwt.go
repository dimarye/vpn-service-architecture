package auth

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

type TokenType string

const (
	TokenTypeAccess  TokenType = "access"
	TokenTypeRefresh TokenType = "refresh"
	TokenTypeSession TokenType = "session"
)

type TokenClaims struct {
	jwt.RegisteredClaims
	UserID    string    `json:"user_id,omitempty"`
	TokenType TokenType `json:"token_type,omitempty"`
	SessionID string    `json:"session_id,omitempty"`
	NodeID    string    `json:"node_id,omitempty"`
	Region    string    `json:"region,omitempty"`
}

type JWTManager struct {
	privateKey    *rsa.PrivateKey
	publicKey     *rsa.PublicKey
	signingMethod jwt.SigningMethod
}

func NewJWTManager(privateKeyPEM, publicKeyPEM string) (*JWTManager, error) {
	block, _ := pem.Decode([]byte(privateKeyPEM))
	if block == nil {
		return nil, errors.New("failed to parse PEM block containing the private key")
	}

	privateKey, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse private key: %w", err)
	}

	block, _ = pem.Decode([]byte(publicKeyPEM))
	if block == nil {
		return nil, errors.New("failed to parse PEM block containing the public key")
	}

	publicKey, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse public key: %w", err)
	}

	rsaPublicKey, ok := publicKey.(*rsa.PublicKey)
	if !ok {
		return nil, errors.New("invalid public key type, expected RSA")
	}

	return &JWTManager{
		privateKey:    privateKey,
		publicKey:     rsaPublicKey,
		signingMethod: jwt.SigningMethodRS256,
	}, nil
}

// GenerateKeyPair generates a new RSA key pair
func GenerateKeyPair() (privateKeyPEM, publicKeyPEM string, err error) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 4096)
	if err != nil {
		return "", "", fmt.Errorf("failed to generate private key: %w", err)
	}

	// Encode private key to PEM
	privateKeyBytes := x509.MarshalPKCS1PrivateKey(privateKey)
	privateKeyPEM = string(pem.EncodeToMemory(
		&pem.Block{
			Type:  "RSA PRIVATE KEY",
			Bytes: privateKeyBytes,
		},
	))

	// Generate and encode public key
	publicKeyBytes, err := x509.MarshalPKIXPublicKey(&privateKey.PublicKey)
	if err != nil {
		return "", "", fmt.Errorf("failed to marshal public key: %w", err)
	}

	publicKeyPEM = string(pem.EncodeToMemory(
		&pem.Block{
			Type:  "PUBLIC KEY",
			Bytes: publicKeyBytes,
		},
	))

	return privateKeyPEM, publicKeyPEM, nil
}

// GenerateToken generates a new JWT token with the given claims and expiration time
func (m *JWTManager) GenerateToken(claims *TokenClaims, expiresIn time.Duration) (string, error) {
	now := time.Now()
	claims.IssuedAt = jwt.NewNumericDate(now)
	claims.ExpiresAt = jwt.NewNumericDate(now.Add(expiresIn))

	token := jwt.NewWithClaims(m.signingMethod, claims)
	return token.SignedString(m.privateKey)
}

// VerifyToken verifies the JWT token and returns the claims
func (m *JWTManager) VerifyToken(tokenString string) (*TokenClaims, error) {
	token, err := jwt.ParseWithClaims(tokenString, &TokenClaims{}, func(token *jwt.Token) (interface{}, error) {
		if _, ok := token.Method.(*jwt.SigningMethodRSA); !ok {
			return nil, fmt.Errorf("unexpected signing method: %v", token.Header["alg"])
		}
		return m.publicKey, nil
	})

	if err != nil {
		return nil, fmt.Errorf("invalid token: %w", err)
	}

	claims, ok := token.Claims.(*TokenClaims)
	if !ok || !token.Valid {
		return nil, errors.New("invalid token claims")
	}

	return claims, nil
}

// GenerateSessionToken generates a session token for a specific node and region
func (m *JWTManager) GenerateSessionToken(userID, sessionID, nodeID, region string, expiresIn time.Duration) (string, error) {
	claims := &TokenClaims{
		UserID:    userID,
		TokenType: TokenTypeSession,
		SessionID: sessionID,
		NodeID:    nodeID,
		Region:    region,
	}

	return m.GenerateToken(claims, expiresIn)
}

// GenerateAccessToken generates an access token
func (m *JWTManager) GenerateAccessToken(userID string, expiresIn time.Duration) (string, error) {
	claims := &TokenClaims{
		UserID:    userID,
		TokenType: TokenTypeAccess,
	}

	return m.GenerateToken(claims, expiresIn)
}

// GenerateRefreshToken generates a refresh token
func (m *JWTManager) GenerateRefreshToken(userID string, expiresIn time.Duration) (string, error) {
	claims := &TokenClaims{
		UserID:    userID,
		TokenType: TokenTypeRefresh,
	}

	return m.GenerateToken(claims, expiresIn)
}
