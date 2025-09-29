package auth

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
)

type AuthService struct {
	jwtManager *JWTManager
	redis      *redis.Client
}

func NewAuthService(jwtManager *JWTManager, redisClient *redis.Client) *AuthService {
	return &AuthService{
		jwtManager: jwtManager,
		redis:      redisClient,
	}
}

// CreateSession creates a new user session
func (s *AuthService) CreateSession(ctx context.Context, userID, nodeID, region string, sessionTTL time.Duration) (*Session, error) {
	sessionID := uuid.New().String()

	// Generate session token
	token, err := s.jwtManager.GenerateSessionToken(userID, sessionID, nodeID, region, sessionTTL)
	if err != nil {
		return nil, fmt.Errorf("failed to generate session token: %w", err)
	}

	// Store session in Redis
	session := &Session{
		ID:           sessionID,
		UserID:       userID,
		NodeID:       nodeID,
		Region:       region,
		Token:        token,
		CreatedAt:    time.Now(),
		ExpiresAt:    time.Now().Add(sessionTTL),
		LastActivity: time.Now(),
		IsActive:     true,
	}

	// Save session to Redis
	err = s.saveSession(ctx, session, sessionTTL)
	if err != nil {
		return nil, fmt.Errorf("failed to save session: %w", err)
	}

	return session, nil
}

// RefreshSession refreshes an existing session
func (s *AuthService) RefreshSession(ctx context.Context, sessionID, userID, nodeID, region string, sessionTTL time.Duration) (*Session, error) {
	// Get existing session
	session, err := s.getSession(ctx, sessionID)
	if err != nil {
		return nil, fmt.Errorf("failed to get session: %w", err)
	}

	// Verify session ownership
	if session.UserID != userID || session.NodeID != nodeID || session.Region != region {
		return nil, errors.New("session verification failed")
	}

	// Generate new session token
	token, err := s.jwtManager.GenerateSessionToken(userID, sessionID, nodeID, region, sessionTTL)
	if err != nil {
		return nil, fmt.Errorf("failed to generate new session token: %w", err)
	}

	// Update session
	session.Token = token
	session.ExpiresAt = time.Now().Add(sessionTTL)
	session.LastActivity = time.Now()

	// Save updated session
	err = s.saveSession(ctx, session, sessionTTL)
	if err != nil {
		return nil, fmt.Errorf("failed to update session: %w", err)
	}

	return session, nil
}

// ValidateSession validates a session token
func (s *AuthService) ValidateSession(ctx context.Context, tokenString string) (*TokenClaims, error) {
	// Verify JWT token
	claims, err := s.jwtManager.VerifyToken(tokenString)
	if err != nil {
		return nil, fmt.Errorf("invalid token: %w", err)
	}

	// Check if session exists and is active
	session, err := s.getSession(ctx, claims.SessionID)
	if err != nil {
		return nil, fmt.Errorf("session not found: %w", err)
	}

	if !session.IsActive {
		return nil, errors.New("session is not active")
	}

	// Update last activity
	session.LastActivity = time.Now()
	err = s.saveSession(ctx, session, time.Until(session.ExpiresAt))
	if err != nil {
		return nil, fmt.Errorf("failed to update session activity: %w", err)
	}

	return claims, nil
}

// InvalidateSession invalidates a session
func (s *AuthService) InvalidateSession(ctx context.Context, sessionID string) error {
	// Delete session from Redis
	_, err := s.redis.Del(ctx, sessionKey(sessionID)).Result()
	if err != nil {
		return fmt.Errorf("failed to delete session: %w", err)
	}

	return nil
}

// BanUser adds a user to the ban list
func (s *AuthService) BanUser(ctx context.Context, userID string, reason string, ttl time.Duration) error {
	// Add user to ban list in Redis
	err := s.redis.Set(ctx, banKey(userID), reason, ttl).Err()
	if err != nil {
		return fmt.Errorf("failed to ban user: %w", err)
	}

	// Invalidate all user sessions
	sessions, err := s.getUserSessions(ctx, userID)
	if err != nil {
		return fmt.Errorf("failed to get user sessions: %w", err)
	}

	for _, sessionID := range sessions {
		_ = s.InvalidateSession(ctx, sessionID)
	}

	return nil
}

// IsUserBanned checks if a user is banned
func (s *AuthService) IsUserBanned(ctx context.Context, userID string) (bool, string, error) {
	reason, err := s.redis.Get(ctx, banKey(userID)).Result()
	if err == redis.Nil {
		return false, "", nil
	}
	if err != nil {
		return false, "", fmt.Errorf("failed to check user ban status: %w", err)
	}

	return true, reason, nil
}

// Helper functions
func (s *AuthService) saveSession(ctx context.Context, session *Session, ttl time.Duration) error {
	// Save session to Redis with TTL
	err := s.redis.Set(ctx, sessionKey(session.ID), session, ttl).Err()
	if err != nil {
		return fmt.Errorf("failed to save session to redis: %w", err)
	}

	// Add to user's session set
	err = s.redis.SAdd(ctx, userSessionsKey(session.UserID), session.ID).Err()
	if err != nil {
		return fmt.Errorf("failed to add session to user sessions: %w", err)
	}

	// Set TTL on the user's session set (optional, but good practice)
	s.redis.Expire(ctx, userSessionsKey(session.UserID), ttl)

	return nil
}

func (s *AuthService) getSession(ctx context.Context, sessionID string) (*Session, error) {
	var session Session
	err := s.redis.Get(ctx, sessionKey(sessionID)).Scan(&session)
	if err == redis.Nil {
		return nil, errors.New("session not found")
	}
	if err != nil {
		return nil, fmt.Errorf("failed to get session: %w", err)
	}

	return &session, nil
}

func (s *AuthService) getUserSessions(ctx context.Context, userID string) ([]string, error) {
	return s.redis.SMembers(ctx, userSessionsKey(userID)).Result()
}

// Redis key helpers
func sessionKey(sessionID string) string {
	return fmt.Sprintf("session:%s", sessionID)
}

func userSessionsKey(userID string) string {
	return fmt.Sprintf("user_sessions:%s", userID)
}

func banKey(userID string) string {
	return fmt.Sprintf("banned_users:%s", userID)
}

// Session represents a user session
type Session struct {
	ID           string    `json:"id"`
	UserID       string    `json:"user_id"`
	NodeID       string    `json:"node_id"`
	Region       string    `json:"region"`
	Token        string    `json:"token"`
	CreatedAt    time.Time `json:"created_at"`
	ExpiresAt    time.Time `json:"expires_at"`
	LastActivity time.Time `json:"last_activity"`
	IsActive     bool      `json:"is_active"`
	Metadata     string    `json:"metadata,omitempty"`
}
