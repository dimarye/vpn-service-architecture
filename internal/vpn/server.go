package vpn

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/your-org/vpn-service/pkg/pb"
)

// server implements the VPNServiceServer interface
type server struct {
	pb.UnimplementedVPNServiceServer
	service *Service
}

// NewServer creates a new gRPC server for the VPN service
func NewServer(service *Service) *grpc.Server {
	srv := &server{service: service}
	grpcServer := grpc.NewServer(
		grpc.ChainUnaryInterceptor(
			srv.loggingInterceptor,
			srv.authInterceptor,
		),
	)
	pb.RegisterVPNServiceServer(grpcServer, srv)
	return grpcServer
}

// Connect establishes a new VPN connection
func (s *server) Connect(ctx context.Context, req *pb.ConnectRequest) (*pb.ConnectResponse, error) {
	// Convert protobuf request to internal request
	connectReq := &ConnectRequest{
		UserID:        req.UserId,
		AccessToken:   req.AccessToken,
		NodeRegion:    req.NodeRegion,
		ClientVersion: req.ClientVersion,
		DeviceID:      req.DeviceId,
		ClientIP:      req.ClientIp,
	}

	// Call service
	resp, err := s.service.Connect(ctx, connectReq)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}

	// Convert internal response to protobuf response
	return &pb.ConnectResponse{
		SessionId:    resp.SessionID,
		SessionToken: resp.SessionToken,
		ExpiresAt:    timestamppb.New(resp.ExpiresAt),
		NodeInfo: &pb.NodeInfo{
			NodeId:     resp.NodeID,
			PublicKey:  resp.NodePublicKey,
			Endpoint:   resp.WireGuardConf.Peer.Endpoint,
			AllowedIps: resp.WireGuardConf.Peer.AllowedIPs,
		},
		WireguardConfig: &pb.WireguardConfig{
			Interface: &pb.InterfaceConfig{
				PrivateKey: resp.WireGuardConf.Interface.PrivateKey,
				Address:    resp.WireGuardConf.Interface.Address,
				Dns:        resp.WireGuardConf.Interface.DNS,
			},
			Peer: &pb.PeerConfig{
				PublicKey:           resp.WireGuardConf.Peer.PublicKey,
				Endpoint:           resp.WireGuardConf.Peer.Endpoint,
				AllowedIps:         resp.WireGuardConf.Peer.AllowedIPs,
				PersistentKeepalive: int32(resp.WireGuardConf.Peer.PersistentKeepalive),
			},
		},
	}, nil
}

// Disconnect terminates a VPN connection
func (s *server) Disconnect(ctx context.Context, req *pb.DisconnectRequest) (*pb.DisconnectResponse, error) {
	err := s.service.Disconnect(ctx, req.SessionId, req.SessionToken)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}

	return &pb.DisconnectResponse{
		Success: true,
		Message: "Successfully disconnected",
	}, nil
}

// RefreshSession refreshes an active session
func (s *server) RefreshSession(ctx context.Context, req *pb.RefreshSessionRequest) (*pb.SessionResponse, error) {
	session, err := s.service.RefreshSession(ctx, &RefreshSessionRequest{
		SessionID:    req.SessionId,
		SessionToken: req.SessionToken,
		AccessToken:  req.AccessToken,
	})
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}

	return &pb.SessionResponse{
		SessionId:    session.ID,
		SessionToken: session.Token,
		ExpiresAt:    timestamppb.New(session.ExpiresAt),
		RefreshIn:    int64(time.Until(session.ExpiresAt).Seconds() - 1800), // 30 minutes before expiry
	}, nil
}

// GetNodeInfo returns information about a node
func (s *server) GetNodeInfo(ctx context.Context, req *pb.NodeInfoRequest) (*pb.NodeInfoResponse, error) {
	node, err := s.service.GetNodeInfo(req.NodeId)
	if err != nil {
		return nil, status.Error(codes.NotFound, err.Error())
	}

	return &pb.NodeInfoResponse{
		NodeId:   node.ID,
		Region:   node.Region,
		Hostname: node.Hostname,
		Ip:       node.PublicIP,
		Port:     int32(node.WireGuardPort),
		PublicKey: node.PublicKey,
	}, nil
}

// GetSessionInfo returns information about a session
func (s *server) GetSessionInfo(ctx context.Context, req *pb.SessionInfoRequest) (*pb.SessionInfoResponse, error) {
	session, err := s.service.GetSessionInfo(ctx, req.SessionId)
	if err != nil {
		return nil, status.Error(codes.NotFound, err.Error())
	}

	return &pb.SessionInfoResponse{
		SessionId:    session.ID,
		UserId:       session.UserID,
		NodeId:       session.NodeID,
		NodeRegion:   session.Region,
		ClientIp:     session.ClientIP,
		ClientVersion: session.ClientVersion,
		DeviceId:     session.DeviceID,
		ConnectedAt:  timestamppb.New(session.ConnectedAt),
		ExpiresAt:    timestamppb.New(session.ExpiresAt),
		BytesUp:      session.BytesUp,
		BytesDown:    session.BytesDown,
		IsActive:     session.IsActive,
	}, nil
}

// authInterceptor authenticates the incoming gRPC request
func (s *server) authInterceptor(ctx context.Context, req interface{}, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (interface{}, error) {
	// Skip auth for public methods
	if info.FullMethod == "/vpn.VPNService/GetNodeInfo" {
		return handler(ctx, req)
	}

	// Extract token from metadata
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return nil, status.Error(codes.Unauthenticated, "metadata is not provided")
	}

	// Get authorization token
	authHeader, ok := md["authorization"]
	if !ok || len(authHeader) == 0 {
		return nil, status.Error(codes.Unauthenticated, "authorization token is not provided")
	}

	token := authHeader[0]
	if token == "" {
		return nil, status.Error(codes.Unauthenticated, "authorization token is empty")
	}

	// Validate token
	_, err := s.service.authSvc.ValidateSession(ctx, token)
	if err != nil {
		return nil, status.Error(codes.Unauthenticated, "invalid token")
	}

	// Add user ID to context
	// ctx = context.WithValue(ctx, "userID", claims.UserID)

	return handler(ctx, req)
}

// loggingInterceptor logs gRPC requests
func (s *server) loggingInterceptor(ctx context.Context, req interface{}, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (interface{}, error) {
	start := time.Now()

	// Call the handler
	resp, err := handler(ctx, req)

	// Log the request
	duration := time.Since(start)
	statusCode := codes.Unknown
	if st, ok := status.FromError(err); ok {
		statusCode = st.Code()
	}

	log.Printf("gRPC - Method:%s, Status:%s, Duration:%s",
		info.FullMethod,
		statusCode,
		duration,
	)

	return resp, err
}

// StartServer starts the gRPC server
func StartServer(service *Service, port int) error {
	lis, err := net.Listen("tcp", fmt.Sprintf(":%d", port))
	if err != nil {
		return fmt.Errorf("failed to listen: %v", err)
	}

	s := grpc.NewServer()
	pb.RegisterVPNServiceServer(s, &server{service: service})

	log.Printf("gRPC server listening at %v", lis.Addr())
	if err := s.Serve(lis); err != nil {
		return fmt.Errorf("failed to serve: %v", err)
	}

	return nil
}
