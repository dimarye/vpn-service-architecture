package vpn

import (
	"time"
)

// Node represents a VPN node in the cluster
type Node struct {
	ID            string    `json:"id"`
	Region        string    `json:"region"`
	Hostname      string    `json:"hostname"`
	PublicIP      string    `json:"public_ip"`
	PrivateIP     string    `json:"private_ip"`
	WireGuardPort int       `json:"wireguard_port"`
	PublicKey     string    `json:"public_key"`
	PrivateKey    string    `json:"private_key"`
	IsPrimary     bool      `json:"is_primary"`
	MaxClients    int       `json:"max_clients"`
	CurrentLoad   float64   `json:"current_load"`
	LastHeartbeat time.Time `json:"last_heartbeat"`
	IsActive      bool      `json:"is_active"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

// Session represents an active VPN session
type Session struct {
	ID            string    `json:"id"`
	UserID        string    `json:"user_id"`
	NodeID        string    `json:"node_id"`
	Region        string    `json:"region"`
	ClientIP      string    `json:"client_ip"`
	ClientVersion string    `json:"client_version"`
	DeviceID      string    `json:"device_id"`
	ConnectedAt   time.Time `json:"connected_at"`
	LastActivity  time.Time `json:"last_activity"`
	ExpiresAt     time.Time `json:"expires_at"`
	BytesUp       int64     `json:"bytes_up"`
	BytesDown     int64     `json:"bytes_down"`
	IsActive      bool      `json:"is_active"`
	WireGuardIP   string    `json:"wireguard_ip"`
	PublicKey     string    `json:"public_key"`
}

// WireGuardConfig represents the WireGuard configuration for a client
type WireGuardConfig struct {
	Interface InterfaceConfig `json:"interface"`
	Peer      PeerConfig     `json:"peer"`
}

type InterfaceConfig struct {
	PrivateKey string   `json:"private_key"`
	Address    string   `json:"address"`
	DNS        []string `json:"dns"`
}

type PeerConfig struct {
	PublicKey           string   `json:"public_key"`
	Endpoint           string   `json:"endpoint"`
	AllowedIPs         []string `json:"allowed_ips"`
	PersistentKeepalive int      `json:"persistent_keepalive,omitempty"`
}

// NodeStats represents statistics for a VPN node
type NodeStats struct {
	NodeID           string  `json:"node_id"`
	Region           string  `json:"region"`
	ActiveSessions   int     `json:"active_sessions"`
	MaxSessions      int     `json:"max_sessions"`
	CPUUsage         float64 `json:"cpu_usage"`
	MemoryUsage      float64 `json:"memory_usage"`
	NetworkIn        int64   `json:"network_in"`
	NetworkOut       int64   `json:"network_out"`
	Uptime           int64   `json:"uptime"`
	LastUpdated      int64   `json:"last_updated"`
}

// User represents a VPN user
type User struct {
	ID            string    `json:"id"`
	Email         string    `json:"email"`
	IsActive      bool      `json:"is_active"`
	IsBanned      bool      `json:"is_banned"`
	BanReason     string    `json:an_reason,omitempty"`
	BanExpiresAt  time.Time `json:"ban_expires_at,omitempty"`
	CreatedAt     time.Time `json:"created_at"`
	LastLoginAt   time.Time `json:"last_login_at,omitempty"`
	CurrentPlan   string    `json:"current_plan"`
	PlanExpiresAt time.Time `json:"plan_expires_at"`
}

// ConnectRequest represents a request to establish a VPN connection
type ConnectRequest struct {
	UserID        string `json:"user_id"`
	AccessToken   string `json:"access_token"`
	NodeRegion    string `json:"node_region"`
	ClientVersion string `json:"client_version"`
	DeviceID      string `json:"device_id"`
	ClientIP      string `json:"client_ip"`
}

// ConnectResponse represents the response to a connection request
type ConnectResponse struct {
	SessionID     string          `json:"session_id"`
	SessionToken  string          `json:"session_token"`
	ExpiresAt     time.Time       `json:"expires_at"`
	WireGuardConf WireGuardConfig `json:"wireguard_config"`
	NodeID        string          `json:"node_id"`
	NodePublicKey string          `json:"node_public_key"`
}

// RefreshSessionRequest represents a request to refresh a session
type RefreshSessionRequest struct {
	SessionID    string `json:"session_id"`
	SessionToken string `json:"session_token"`
	AccessToken  string `json:"access_token"`
}

// ErrorResponse represents an error response
type ErrorResponse struct {
	Error   string `json:"error"`
	Code    int    `json:"code"`
	Message string `json:"message,omitempty"`
}
