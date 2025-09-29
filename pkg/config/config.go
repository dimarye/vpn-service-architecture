package config

type Config struct {
    // Server Configuration
    HTTPPort     int    `envconfig:"HTTP_PORT" default:"8080"`
    GRPCPort     int    `envconfig:"GRPC_PORT" default:"50051"`
    Environment  string `envconfig:"ENV" default:"development"`
    ServiceName  string `envconfig:"SERVICE_NAME" default:"vpn-service"`
    
    // JWT Configuration
    JWTSecret          string `envconfig:"JWT_SECRET" required:"true"`
    AccessTokenExpiry  int    `envconfig:"ACCESS_TOKEN_EXPIRY" default:"1800"` // 30 minutes
    RefreshTokenExpiry int    `envconfig:"REFRESH_TOKEN_EXPIRY" default:"2592000"` // 30 days
    SessionTokenExpiry int    `envconfig:"SESSION_TOKEN_EXPIRY" default:"10800"` // 3 hours
    
    // Database
    DBHost     string `envconfig:"DB_HOST" default:"localhost"`
    DBPort     int    `envconfig:"DB_PORT" default:"5432"`
    DBUser     string `envconfig:"DB_USER" required:"true"`
    DBPassword string `envconfig:"DB_PASSWORD" required:"true"`
    DBName     string `envconfig:"DB_NAME" default:"vpnservice"`
    
    // Redis
    RedisHost     string `envconfig:"REDIS_HOST" default:"localhost"`
    RedisPort     int    `envconfig:"REDIS_PORT" default:"6379"`
    RedisPassword string `envconfig:"REDIS_PASSWORD"`
    RedisDB       int    `envconfig:"REDIS_DB" default:"0"`
    
    // Billing
    BillingGRPCEndpoint string `envconfig:"BILLING_GRPC_ENDPOINT" default:"billing:50051"`
    
    // VPN
    NodeID      string `envconfig:"NODE_ID" required:"true"`
    NodeRegion  string `envconfig:"NODE_REGION" required:"true"`
    NodeIP      string `envconfig:"NODE_IP" required:"true"`
    
    // Rate Limiting
    RateLimit     int `envconfig:"RATE_LIMIT" default:"100"`
    RateLimitBurst int `envconfig:"RATE_LIMIT_BURST" default:"50"`
}
