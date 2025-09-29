package vpn

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/your-org/vpn-service/internal/auth"
)

var (
	// ErrSessionNotFound is returned when a session is not found
	ErrSessionNotFound = errors.New("session not found")
	// ErrNodeNotFound is returned when a node is not found
	ErrNodeNotFound = errors.New("node not found")
	// ErrNodeFull is returned when a node has reached its capacity
	ErrNodeFull = errors.New("node is at full capacity")
	// ErrInvalidCredentials is returned when authentication fails
	ErrInvalidCredentials = errors.New("invalid credentials")
)

// Service represents the VPN service
type Service struct {
	nodes    map[string]*Node
	nodesMu  sync.RWMutex
	nodeID   string
	region   string
	redis    *redis.Client
	authSvc  *auth.AuthService
	wgClient *wgctrl.Client
}

// NewService creates a new VPN service
func NewService(nodeID, region string, redisClient *redis.Client, authSvc *auth.AuthService) (*Service, error) {
	wgClient, err := wgctrl.New()
	if err != nil {
		return nil, fmt.Errorf("failed to create wireguard client: %w", err)
	}

	service := &Service{
		nodes:    make(map[string]*Node),
		nodeID:   nodeID,
		region:   region,
		redis:    redisClient,
		authSvc:  authSvc,
		wgClient: wgClient,
	}

	// Start background tasks
	go service.cleanupExpiredSessions()

	return service, nil
}

// Connect establishes a new VPN connection
func (s *Service) Connect(ctx context.Context, req *ConnectRequest) (*ConnectResponse, error) {
	// Verify access token
	claims, err := s.authSvc.ValidateSession(ctx, req.AccessToken)
	if err != nil {
		return nil, fmt.Errorf("invalid access token: %w", err)
	}

	// Check if user is banned
	isBanned, reason, err := s.authSvc.IsUserBanned(ctx, claims.UserID)
	if err != nil {
		return nil, fmt.Errorf("failed to check user ban status: %w", err)
	}
	if isBanned {
		return nil, fmt.Errorf("user is banned: %s", reason)
	}

	// Get or create node
	node, err := s.getOrCreateNode(req.NodeRegion)
	if err != nil {
		return nil, fmt.Errorf("failed to get node: %w", err)
	}

	// Check node capacity
	if node.CurrentLoad >= float64(node.MaxClients) {
		return nil, ErrNodeFull
	}

	// Generate WireGuard keys
	privateKey, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		return nil, fmt.Errorf("failed to generate private key: %w", err)
	}
	publicKey := privateKey.PublicKey()

	// Generate unique IP for the client
	ip, err := s.allocateIP()
	if err != nil {
		return nil, fmt.Errorf("failed to allocate IP: %w", err)
	}

	// Create session
	sessionID := uuid.New().String()
	session := &Session{
		ID:            sessionID,
		UserID:        claims.UserID,
		NodeID:        node.ID,
		Region:        node.Region,
		ClientIP:      req.ClientIP,
		ClientVersion: req.ClientVersion,
		DeviceID:      req.DeviceID,
		ConnectedAt:   time.Now(),
		LastActivity:  time.Now(),
		ExpiresAt:     time.Now().Add(3 * time.Hour), // Default session TTL
		IsActive:      true,
		WireGuardIP:   ip,
		PublicKey:     publicKey.String(),
	}

	// Save session
	err = s.saveSession(ctx, session)
	if err != nil {
		return nil, fmt.Errorf("failed to save session: %w", err)
	}

	// Generate session token
	sessionToken, err := s.authSvc.GenerateSessionToken(claims.UserID, sessionID, node.ID, node.Region, 3*time.Hour)
	if err != nil {
		return nil, fmt.Errorf("failed to generate session token: %w", err)
	}

	// Configure WireGuard peer
	peerCfg := wgtypes.PeerConfig{
		PublicKey:         publicKey,
		AllowedIPs:        []net.IPNet{{IP: net.ParseIP(ip), Mask: net.CIDRMask(32, 32)}},
		ReplaceAllowedIPs: true,
	}

	// Apply WireGuard configuration
	err = s.wgClient.ConfigureDevice("wg0", wgtypes.Config{
		Peers: []wgtypes.PeerConfig{peerCfg},
	})
	if err != nil {
		return nil, fmt.Errorf("failed to configure wireguard: %w", err)
	}

	// Build response
	wgConfig := WireGuardConfig{
		Interface: InterfaceConfig{
			PrivateKey: privateKey.String(),
			Address:    ip + "/32",
			DNS:        []string{"1.1.1.1", "1.0.0.1"}, // Default DNS
		},
		Peer: PeerConfig{
			PublicKey:           node.PublicKey,
			Endpoint:           fmt.Sprintf("%s:%d", node.PublicIP, node.WireGuardPort),
			AllowedIPs:         []string{"0.0.0.0/0", "::/0"},
			PersistentKeepalive: 25,
		},
	}

	return &ConnectResponse{
		SessionID:     sessionID,
		SessionToken:  sessionToken,
		ExpiresAt:     session.ExpiresAt,
		WireGuardConf: wgConfig,
		NodeID:        node.ID,
		NodePublicKey: node.PublicKey,
	}, nil
}

// Disconnect terminates a VPN connection
func (s *Service) Disconnect(ctx context.Context, sessionID, sessionToken string) error {
	// Verify session token
	claims, err := s.authSvc.ValidateSession(ctx, sessionToken)
	if err != nil {
		return fmt.Errorf("invalid session token: %w", err)
	}

	// Get session
	session, err := s.getSession(ctx, sessionID)
	if err != nil {
		return fmt.Errorf("failed to get session: %w", err)
	}

	// Verify session ownership
	if session.UserID != claims.UserID {
		return ErrInvalidCredentials
	}

	// Remove WireGuard peer
	publicKey, err := wgtypes.ParseKey(session.PublicKey)
	if err != nil {
		return fmt.Errorf("invalid public key: %w", err)
	}

	err = s.wgClient.ConfigureDevice("wg0", wgtypes.Config{
		Peers: []wgtypes.PeerConfig{
			{
				PublicKey: publicKey,
				Remove:    true,
			},
		},
	})
	if err != nil {
		return fmt.Errorf("failed to remove wireguard peer: %w", err)
	}

	// Invalidate session
	session.IsActive = false
	err = s.saveSession(ctx, session)
	if err != nil {
		return fmt.Errorf("failed to update session: %w", err)
	}

	return nil
}

// RefreshSession refreshes an active session
func (s *Service) RefreshSession(ctx context.Context, req *RefreshSessionRequest) (*Session, error) {
	// Verify access token
	_, err := s.authSvc.ValidateSession(ctx, req.AccessToken)
	if err != nil {
		return nil, fmt.Errorf("invalid access token: %w", err)
	}

	// Get session
	session, err := s.getSession(ctx, req.SessionID)
	if err != nil {
		return nil, fmt.Errorf("failed to get session: %w", err)
	}

	// Verify session token
	claims, err := s.authSvc.ValidateSession(ctx, req.SessionToken)
	if err != nil {
		return nil, fmt.Errorf("invalid session token: %w", err)
	}

	// Verify session ownership
	if session.UserID != claims.UserID || session.ID != claims.SessionID {
		return nil, ErrInvalidCredentials
	}

	// Update session
	session.ExpiresAt = time.Now().Add(3 * time.Hour) // Extend session
	session.LastActivity = time.Now()

	// Save session
	err = s.saveSession(ctx, session)
	if err != nil {
		return nil, fmt.Errorf("failed to update session: %w", err)
	}

	return session, nil
}

// GetNodeInfo returns information about a node
func (s *Service) GetNodeInfo(nodeID string) (*Node, error) {
	s.nodesMu.RLock()
	defer s.nodesMu.RUnlock()

	node, exists := s.nodes[nodeID]
	if !exists {
		return nil, ErrNodeNotFound
	}

	return node, nil
}

// GetSessionInfo returns information about a session
func (s *Service) GetSessionInfo(ctx context.Context, sessionID string) (*Session, error) {
	return s.getSession(ctx, sessionID)
}

// Helper methods

func (s *Service) getOrCreateNode(region string) (*Node, error) {
	s.nodesMu.Lock()
	defer s.nodesMu.Unlock()

	// Try to find an existing node in the region
	for _, node := range s.nodes {
		if node.Region == region && node.IsActive {
			return node, nil
		}
	}

	// If no node found, create a new one (in a real implementation, this would be a separate process)
	node := &Node{
		ID:            s.nodeID,
		Region:        region,
		PublicIP:      "your-node-ip", // This should be set from config
		WireGuardPort: 51820,
		IsActive:      true,
		MaxClients:    1000,
		CurrentLoad:   0,
		CreatedAt:     time.Now(),
	}

	// Generate WireGuard keys
	privateKey, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		return nil, fmt.Errorf("failed to generate private key: %w", err)
	}
	node.PrivateKey = privateKey.String()
	node.PublicKey = privateKey.PublicKey().String()

	s.nodes[node.ID] = node

	return node, nil
}

func (s *Service) allocateIP() (string, error) {
	// In a real implementation, this would manage IP allocation from a pool
	// For simplicity, we'll generate a random IP in the 10.8.0.0/24 range
	ip := make([]byte, 4)
	ip[0] = 10
	ip[1] = 8
	ip[2] = 0
	_, err := rand.Read(ip[3:])
	if err != nil {
		return "", fmt.Errorf("failed to generate random IP: %w", err)
	}
	ip[3] = ip[3]%254 + 1 // Ensure it's not 0 or 255

	return fmt.Sprintf("%d.%d.%d.%d", ip[0], ip[1], ip[2], ip[3]), nil
}

func (s *Service) getSession(ctx context.Context, sessionID string) (*Session, error) {
	key := fmt.Sprintf("session:%s", sessionID)
	var session Session

	err := s.redis.Get(ctx, key).Scan(&session)
	if err == redis.Nil {
		return nil, ErrSessionNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("failed to get session: %w", err)
	}

	return &session, nil
}

func (s *Service) saveSession(ctx context.Context, session *Session) error {
	key := fmt.Sprintf("session:%s", session.ID)
	err := s.redis.Set(ctx, key, session, time.Until(session.ExpiresAt)).Err()
	if err != nil {
		return fmt.Errorf("failed to save session: %w", err)
	}

	// Add to user's active sessions set
	userSessionsKey := fmt.Sprintf("user_sessions:%s", session.UserID)
	err = s.redis.SAdd(ctx, userSessionsKey, session.ID).Err()
	if err != nil {
		return fmt.Errorf("failed to update user sessions: %w", err)
	}

	// Set TTL on the user's sessions set
	s.redis.Expire(ctx, userSessionsKey, 24*time.Hour)

	return nil
}

func (s *Service) cleanupExpiredSessions() {
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()

	for range ticker.C {
		// In a real implementation, this would scan for and clean up expired sessions
		// and remove their WireGuard peers
	}
}

// Helper function to compare tokens in constant time
func secureCompare(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// Helper function to generate a random string
func generateRandomString(n int) (string, error) {
	bytes := make([]byte, n)
	_, err := rand.Read(bytes)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(bytes), nil
}
