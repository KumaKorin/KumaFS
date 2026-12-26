package config

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/BurntSushi/toml"
)

const (
	KiB = 1024
	MiB = 1024 * KiB
	GiB = 1024 * MiB
)

// Config holds all runtime configuration for KumaFS.
type Config struct {
	ConfigFile string

	// Server listener addresses
	AdminListen  string
	S3Listen     string
	WebDAVListen string // empty or "off" disables
	SFTPListen   string // empty or "off" disables
	LogLevel     string

	// Initial Admin bootstrap settings
	AdminUser      string
	AdminPassword  string
	BootstrapLocal bool

	// Database settings (default sqlite; optional mysql)
	DBDriver       string
	DBDSN          string
	DBMaxOpenConns int
	DBMaxIdleConns int

	// Optional Redis for multipart upload metadata (never stores file payload bytes)
	RedisEnabled  bool
	RedisAddr     string
	RedisPassword string
	RedisDB       int
	RedisPrefix   string

	// Optional MIAOMC Passport Server v1.1.0+ SSO integration
	PassportEnabled     bool
	PassportBaseURL     string
	PassportAppID       string
	PassportAppSecret   string
	PassportCallbackURL string

	// Security settings
	MasterKey      string
	TrustedProxies []string

	// S3 protocol settings (runtime overrides stored in database settings table take precedence once saved)
	S3Region      string
	S3BaseDomains []string
	CORSOrigins   []string

	// Storage & temp spool settings
	DataDir            string
	TempDir            string
	TempSoftLimitBytes int64
	TempHardLimitBytes int64
	UploadPartTTL      time.Duration
	FlushConcurrency   int
}

type tomlConfig struct {
	Server   tomlServerConfig   `toml:"server"`
	Admin    tomlAdminConfig    `toml:"admin"`
	Database tomlDatabaseConfig `toml:"database"`
	Redis    tomlRedisConfig    `toml:"redis"`
	Passport tomlPassportConfig `toml:"passport"`
	Security tomlSecurityConfig `toml:"security"`
	S3       tomlS3Config       `toml:"s3"`
	Storage  tomlStorageConfig  `toml:"storage"`
}

type tomlServerConfig struct {
	AdminListen  *string `toml:"admin_listen"`
	S3Listen     *string `toml:"s3_listen"`
	WebDAVListen *string `toml:"webdav_listen"`
	SFTPListen   *string `toml:"sftp_listen"`
	LogLevel     *string `toml:"log_level"`
}

type tomlAdminConfig struct {
	Username       *string `toml:"username"`
	Password       *string `toml:"password"`
	BootstrapLocal *bool   `toml:"bootstrap_local"`
}

type tomlDatabaseConfig struct {
	Driver       *string `toml:"driver"`
	DSN          *string `toml:"dsn"`
	MaxOpenConns *int    `toml:"max_open_conns"`
	MaxIdleConns *int    `toml:"max_idle_conns"`
}

type tomlRedisConfig struct {
	Enabled  *bool   `toml:"enabled"`
	Addr     *string `toml:"addr"`
	Password *string `toml:"password"`
	DB       *int    `toml:"db"`
	Prefix   *string `toml:"prefix"`
}

type tomlPassportConfig struct {
	Enabled     *bool   `toml:"enabled"`
	BaseURL     *string `toml:"base_url"`
	AppID       *string `toml:"app_id"`
	AppSecret   *string `toml:"app_secret"`
	CallbackURL *string `toml:"callback_url"`
}

type tomlSecurityConfig struct {
	MasterKey      *string  `toml:"master_key"`
	TrustedProxies []string `toml:"trusted_proxies"`
}

type tomlS3Config struct {
	Region             *string  `toml:"region"`
	BaseDomains        []string `toml:"base_domains"`
	CORSAllowedOrigins []string `toml:"cors_allowed_origins"`
}

type tomlStorageConfig struct {
	DataDir          *string `toml:"data_dir"`
	TempDir          *string `toml:"temp_dir"`
	TempSoftLimit    *string `toml:"temp_soft_limit"`
	TempHardLimit    *string `toml:"temp_hard_limit"`
	UploadPartTTL    *string `toml:"upload_part_ttl"`
	FlushConcurrency *int    `toml:"flush_concurrency"`
}

// DefaultConfig returns sensible defaults for KumaFS.
func DefaultConfig() *Config {
	return &Config{
		AdminListen:        ":6767",
		S3Listen:           ":9000",
		WebDAVListen:       ":9001",
		SFTPListen:         ":2022",
		LogLevel:           "info",
		AdminUser:          "admin",
		AdminPassword:      "kumafs123",
		BootstrapLocal:     true,
		DBDriver:           "sqlite",
		DBMaxOpenConns:     25,
		DBMaxIdleConns:     10,
		RedisEnabled:       false,
		RedisAddr:          "127.0.0.1:6379",
		RedisDB:            0,
		RedisPrefix:        "kumafs:",
		PassportEnabled:    false,
		PassportBaseURL:    "https://passport.miaomc.cn/api/v1",
		TrustedProxies:     []string{"127.0.0.1/8", "::1/128"},
		S3Region:           "us-east-1",
		S3BaseDomains:      []string{"s3.localhost"},
		CORSOrigins:        []string{"*"},
		DataDir:            "./data",
		TempDir:            "",
		TempSoftLimitBytes: 16 * GiB,
		TempHardLimitBytes: 18 * GiB,
		UploadPartTTL:      24 * time.Hour,
		FlushConcurrency:   4,
	}
}

// Load builds Config using priority: Defaults < config.toml < Environment Variables.
func Load(configPath string) (*Config, error) {
	cfg := DefaultConfig()

	resolvedPath, explicit := resolveConfigPath(configPath)
	if resolvedPath != "" {
		if err := applyTOMLFile(cfg, resolvedPath); err != nil {
			if explicit || !errors.Is(err, os.ErrNotExist) {
				return nil, fmt.Errorf("load config file %q: %w", resolvedPath, err)
			}
		} else {
			cfg.ConfigFile = resolvedPath
		}
	}

	if err := applyEnvOverrides(cfg); err != nil {
		return nil, err
	}

	if cfg.TempDir == "" {
		cfg.TempDir = filepath.Join(cfg.DataDir, "tmp")
	}
	if err := cfg.Normalize(); err != nil {
		return nil, err
	}
	return cfg, nil
}

func resolveConfigPath(flagPath string) (string, bool) {
	if p := strings.TrimSpace(flagPath); p != "" {
		return p, true
	}
	if p := strings.TrimSpace(os.Getenv("CONFIG_FILE")); p != "" {
		return p, true
	}
	candidates := []string{"./config.toml", "/data/config.toml"}
	for _, c := range candidates {
		if info, err := os.Stat(c); err == nil && !info.IsDir() {
			return c, false
		}
	}
	return "", false
}

func applyTOMLFile(cfg *Config, path string) error {
	var tc tomlConfig
	meta, err := toml.DecodeFile(path, &tc)
	if err != nil {
		return err
	}
	if undec := meta.Undecoded(); len(undec) > 0 {
		keys := make([]string, 0, len(undec))
		for _, k := range undec {
			keys = append(keys, k.String())
		}
		return fmt.Errorf("unknown config key(s): %s", strings.Join(keys, ", "))
	}

	if tc.Server.AdminListen != nil {
		cfg.AdminListen = strings.TrimSpace(*tc.Server.AdminListen)
	}
	if tc.Server.S3Listen != nil {
		cfg.S3Listen = strings.TrimSpace(*tc.Server.S3Listen)
	}
	if tc.Server.WebDAVListen != nil {
		cfg.WebDAVListen = strings.TrimSpace(*tc.Server.WebDAVListen)
	}
	if tc.Server.SFTPListen != nil {
		cfg.SFTPListen = strings.TrimSpace(*tc.Server.SFTPListen)
	}
	if tc.Server.LogLevel != nil {
		cfg.LogLevel = strings.ToLower(strings.TrimSpace(*tc.Server.LogLevel))
	}

	if tc.Admin.Username != nil {
		cfg.AdminUser = strings.TrimSpace(*tc.Admin.Username)
	}
	if tc.Admin.Password != nil {
		cfg.AdminPassword = *tc.Admin.Password
	}
	if tc.Admin.BootstrapLocal != nil {
		cfg.BootstrapLocal = *tc.Admin.BootstrapLocal
	}

	if tc.Database.Driver != nil {
		cfg.DBDriver = strings.ToLower(strings.TrimSpace(*tc.Database.Driver))
	}
	if tc.Database.DSN != nil {
		cfg.DBDSN = strings.TrimSpace(*tc.Database.DSN)
	}
	if tc.Database.MaxOpenConns != nil && *tc.Database.MaxOpenConns > 0 {
		cfg.DBMaxOpenConns = *tc.Database.MaxOpenConns
	}
	if tc.Database.MaxIdleConns != nil && *tc.Database.MaxIdleConns >= 0 {
		cfg.DBMaxIdleConns = *tc.Database.MaxIdleConns
	}

	if tc.Redis.Enabled != nil {
		cfg.RedisEnabled = *tc.Redis.Enabled
	}
	if tc.Redis.Addr != nil {
		cfg.RedisAddr = strings.TrimSpace(*tc.Redis.Addr)
	}
	if tc.Redis.Password != nil {
		cfg.RedisPassword = *tc.Redis.Password
	}
	if tc.Redis.DB != nil && *tc.Redis.DB >= 0 {
		cfg.RedisDB = *tc.Redis.DB
	}
	if tc.Redis.Prefix != nil {
		cfg.RedisPrefix = strings.TrimSpace(*tc.Redis.Prefix)
	}

	if tc.Passport.Enabled != nil {
		cfg.PassportEnabled = *tc.Passport.Enabled
	}
	if tc.Passport.BaseURL != nil {
		cfg.PassportBaseURL = strings.TrimSpace(*tc.Passport.BaseURL)
	}
	if tc.Passport.AppID != nil {
		cfg.PassportAppID = strings.TrimSpace(*tc.Passport.AppID)
	}
	if tc.Passport.AppSecret != nil {
		cfg.PassportAppSecret = strings.TrimSpace(*tc.Passport.AppSecret)
	}
	if tc.Passport.CallbackURL != nil {
		cfg.PassportCallbackURL = strings.TrimSpace(*tc.Passport.CallbackURL)
	}

	if tc.Security.MasterKey != nil {
		cfg.MasterKey = strings.TrimSpace(*tc.Security.MasterKey)
	}
	if tc.Security.TrustedProxies != nil {
		cfg.TrustedProxies = CleanList(tc.Security.TrustedProxies)
	}

	if tc.S3.Region != nil {
		cfg.S3Region = strings.TrimSpace(*tc.S3.Region)
	}
	if tc.S3.BaseDomains != nil {
		cfg.S3BaseDomains = CleanList(tc.S3.BaseDomains)
	}
	if tc.S3.CORSAllowedOrigins != nil {
		cfg.CORSOrigins = CleanList(tc.S3.CORSAllowedOrigins)
	}

	if tc.Storage.DataDir != nil {
		cfg.DataDir = strings.TrimSpace(*tc.Storage.DataDir)
	}
	if tc.Storage.TempDir != nil {
		cfg.TempDir = strings.TrimSpace(*tc.Storage.TempDir)
	}
	if tc.Storage.TempSoftLimit != nil {
		n, err := ParseBytes(*tc.Storage.TempSoftLimit)
		if err != nil {
			return fmt.Errorf("invalid storage.temp_soft_limit: %w", err)
		}
		cfg.TempSoftLimitBytes = n
	}
	if tc.Storage.TempHardLimit != nil {
		n, err := ParseBytes(*tc.Storage.TempHardLimit)
		if err != nil {
			return fmt.Errorf("invalid storage.temp_hard_limit: %w", err)
		}
		cfg.TempHardLimitBytes = n
	}
	if tc.Storage.UploadPartTTL != nil {
		d, err := time.ParseDuration(strings.TrimSpace(*tc.Storage.UploadPartTTL))
		if err != nil {
			return fmt.Errorf("invalid storage.upload_part_ttl: %w", err)
		}
		cfg.UploadPartTTL = d
	}
	if tc.Storage.FlushConcurrency != nil && *tc.Storage.FlushConcurrency > 0 {
		cfg.FlushConcurrency = *tc.Storage.FlushConcurrency
	}
	return nil
}

func applyEnvOverrides(cfg *Config) error {
	if v := strings.TrimSpace(os.Getenv("ADMIN_LISTEN")); v != "" {
		cfg.AdminListen = v
	}
	if v := strings.TrimSpace(os.Getenv("S3_LISTEN")); v != "" {
		cfg.S3Listen = v
	}
	if v, ok := os.LookupEnv("WEBDAV_LISTEN"); ok {
		cfg.WebDAVListen = strings.TrimSpace(v)
	}
	if v, ok := os.LookupEnv("SFTP_LISTEN"); ok {
		cfg.SFTPListen = strings.TrimSpace(v)
	}
	if v := strings.TrimSpace(os.Getenv("LOG_LEVEL")); v != "" {
		cfg.LogLevel = strings.ToLower(v)
	}

	if v := strings.TrimSpace(os.Getenv("ADMIN_USER")); v != "" {
		cfg.AdminUser = v
	}
	if v, ok := os.LookupEnv("ADMIN_PASSWORD"); ok && v != "" {
		cfg.AdminPassword = v
	}
	if v := strings.TrimSpace(os.Getenv("BOOTSTRAP_LOCAL")); v != "" {
		cfg.BootstrapLocal = parseBool(v)
	}

	if v := strings.TrimSpace(os.Getenv("DB_DRIVER")); v != "" {
		cfg.DBDriver = strings.ToLower(v)
	}
	if v, ok := os.LookupEnv("DB_DSN"); ok && strings.TrimSpace(v) != "" {
		cfg.DBDSN = strings.TrimSpace(v)
	}
	if v := strings.TrimSpace(os.Getenv("DB_MAX_OPEN_CONNS")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			return fmt.Errorf("invalid DB_MAX_OPEN_CONNS: %q", v)
		}
		cfg.DBMaxOpenConns = n
	}
	if v := strings.TrimSpace(os.Getenv("DB_MAX_IDLE_CONNS")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			return fmt.Errorf("invalid DB_MAX_IDLE_CONNS: %q", v)
		}
		cfg.DBMaxIdleConns = n
	}

	if v := strings.TrimSpace(os.Getenv("REDIS_ENABLED")); v != "" {
		cfg.RedisEnabled = parseBool(v)
	}
	if v := strings.TrimSpace(os.Getenv("REDIS_ADDR")); v != "" {
		cfg.RedisAddr = v
	}
	if v, ok := os.LookupEnv("REDIS_PASSWORD"); ok {
		cfg.RedisPassword = v
	}
	if v := strings.TrimSpace(os.Getenv("REDIS_DB")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			return fmt.Errorf("invalid REDIS_DB: %q", v)
		}
		cfg.RedisDB = n
	}
	if v := strings.TrimSpace(os.Getenv("REDIS_PREFIX")); v != "" {
		cfg.RedisPrefix = v
	}

	if v := strings.TrimSpace(os.Getenv("PASSPORT_ENABLED")); v != "" {
		cfg.PassportEnabled = parseBool(v)
	}
	if v := strings.TrimSpace(os.Getenv("PASSPORT_BASE_URL")); v != "" {
		cfg.PassportBaseURL = v
	}
	if v := strings.TrimSpace(os.Getenv("PASSPORT_APP_ID")); v != "" {
		cfg.PassportAppID = v
	}
	if v, ok := os.LookupEnv("PASSPORT_APP_SECRET"); ok && strings.TrimSpace(v) != "" {
		cfg.PassportAppSecret = strings.TrimSpace(v)
	}
	if v := strings.TrimSpace(os.Getenv("PASSPORT_CALLBACK_URL")); v != "" {
		cfg.PassportCallbackURL = v
	}

	if v, ok := os.LookupEnv("KUMAFS_MASTER_KEY"); ok && strings.TrimSpace(v) != "" {
		cfg.MasterKey = strings.TrimSpace(v)
	}
	if v, ok := os.LookupEnv("TRUSTED_PROXIES"); ok {
		cfg.TrustedProxies = CleanList(strings.Split(v, ","))
	}

	if v := strings.TrimSpace(os.Getenv("S3_REGION")); v != "" {
		cfg.S3Region = v
	}
	if v, ok := os.LookupEnv("S3_BASE_DOMAINS"); ok {
		cfg.S3BaseDomains = CleanList(strings.Split(v, ","))
	}
	if v, ok := os.LookupEnv("CORS_ALLOWED_ORIGINS"); ok {
		cfg.CORSOrigins = CleanList(strings.Split(v, ","))
	}

	if v := strings.TrimSpace(os.Getenv("DATA_DIR")); v != "" {
		cfg.DataDir = v
	}
	if v := strings.TrimSpace(os.Getenv("TEMP_DIR")); v != "" {
		cfg.TempDir = v
	}
	if v := strings.TrimSpace(os.Getenv("TEMP_SOFT_LIMIT")); v != "" {
		n, err := ParseBytes(v)
		if err != nil {
			return fmt.Errorf("invalid TEMP_SOFT_LIMIT: %w", err)
		}
		cfg.TempSoftLimitBytes = n
	}
	if v := strings.TrimSpace(os.Getenv("TEMP_HARD_LIMIT")); v != "" {
		n, err := ParseBytes(v)
		if err != nil {
			return fmt.Errorf("invalid TEMP_HARD_LIMIT: %w", err)
		}
		cfg.TempHardLimitBytes = n
	}
	if v := strings.TrimSpace(os.Getenv("UPLOAD_PART_TTL")); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			return fmt.Errorf("invalid UPLOAD_PART_TTL: %w", err)
		}
		cfg.UploadPartTTL = d
	}
	if v := strings.TrimSpace(os.Getenv("FLUSH_CONCURRENCY")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			return fmt.Errorf("invalid FLUSH_CONCURRENCY: %q", v)
		}
		cfg.FlushConcurrency = n
	}
	return nil
}

// Normalize validates and normalizes derived limits and listener flags.
func (c *Config) Normalize() error {
	if c.AdminListen == "" {
		return fmt.Errorf("server.admin_listen is required")
	}
	if c.S3Listen == "" {
		return fmt.Errorf("server.s3_listen is required")
	}
	if strings.EqualFold(c.WebDAVListen, "off") || strings.EqualFold(c.WebDAVListen, "disabled") {
		c.WebDAVListen = ""
	}
	if strings.EqualFold(c.SFTPListen, "off") || strings.EqualFold(c.SFTPListen, "disabled") {
		c.SFTPListen = ""
	}
	if c.AdminUser == "" {
		c.AdminUser = "admin"
	}
	c.DBDriver = strings.ToLower(strings.TrimSpace(c.DBDriver))
	if c.DBDriver == "" {
		c.DBDriver = "sqlite"
	}
	if c.DBDriver != "sqlite" && c.DBDriver != "mysql" {
		return fmt.Errorf("unsupported database.driver %q (expected sqlite or mysql)", c.DBDriver)
	}
	if c.DBDriver == "mysql" && c.DBDSN == "" {
		return fmt.Errorf("database.dsn (DB_DSN) is required when driver=mysql")
	}
	if c.DBMaxOpenConns < 1 {
		c.DBMaxOpenConns = 25
	}
	if c.DBMaxIdleConns < 0 {
		c.DBMaxIdleConns = 10
	}
	if c.RedisPrefix == "" {
		c.RedisPrefix = "kumafs:"
	}
	if strings.TrimSpace(c.PassportBaseURL) == "" {
		c.PassportBaseURL = "https://passport.miaomc.cn/api/v1"
	} else {
		c.PassportBaseURL = strings.TrimRight(strings.TrimSpace(c.PassportBaseURL), "/")
	}
	for _, tp := range c.TrustedProxies {
		if strings.Contains(tp, "/") {
			if _, _, err := net.ParseCIDR(tp); err != nil {
				return fmt.Errorf("invalid security.trusted_proxies CIDR %q: %w", tp, err)
			}
		} else if net.ParseIP(tp) == nil {
			return fmt.Errorf("invalid security.trusted_proxies IP %q", tp)
		}
	}
	if c.S3Region == "" {
		c.S3Region = "us-east-1"
	}
	if c.DataDir == "" {
		c.DataDir = "./data"
	}
	if c.TempDir == "" {
		c.TempDir = filepath.Join(c.DataDir, "tmp")
	}
	if c.TempHardLimitBytes <= 0 {
		return fmt.Errorf("temp_hard_limit must be positive")
	}
	if c.TempSoftLimitBytes <= 0 || c.TempSoftLimitBytes > c.TempHardLimitBytes {
		c.TempSoftLimitBytes = c.TempHardLimitBytes
	}
	if c.UploadPartTTL <= 0 {
		c.UploadPartTTL = 24 * time.Hour
	}
	if c.FlushConcurrency < 1 {
		c.FlushConcurrency = 1
	}
	return nil
}

func (c *Config) DBPath() string {
	return filepath.Join(c.DataDir, "kumafs.db")
}

func (c *Config) RcloneConfPath() string {
	return filepath.Join(c.DataDir, "rclone.conf")
}

func (c *Config) SSHHostKeyPath() string {
	return filepath.Join(c.DataDir, "ssh_host_ed25519_key")
}

func (c *Config) DefaultStorageDir() string {
	return filepath.Join(c.DataDir, "default-storage")
}

func CleanList(items []string) []string {
	out := make([]string, 0, len(items))
	seen := make(map[string]struct{}, len(items))
	for _, item := range items {
		s := strings.TrimSpace(item)
		if s == "" {
			continue
		}
		key := strings.ToLower(s)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, s)
	}
	return out
}

func parseBool(v string) bool {
	s := strings.TrimSpace(strings.ToLower(v))
	return s == "1" || s == "true" || s == "yes" || s == "on"
}

func ParseBytes(raw string) (int64, error) {
	s := strings.TrimSpace(strings.ToUpper(raw))
	if s == "" {
		return 0, fmt.Errorf("empty byte size")
	}
	suffixes := []struct {
		suffix string
		mult   int64
	}{
		{"TIB", 1024 * GiB},
		{"TB", 1024 * GiB},
		{"T", 1024 * GiB},
		{"GIB", GiB},
		{"GB", GiB},
		{"G", GiB},
		{"MIB", MiB},
		{"MB", MiB},
		{"M", MiB},
		{"KIB", KiB},
		{"KB", KiB},
		{"K", KiB},
		{"B", 1},
	}
	for _, item := range suffixes {
		if strings.HasSuffix(s, item.suffix) {
			numStr := strings.TrimSpace(strings.TrimSuffix(s, item.suffix))
			n, err := strconv.ParseInt(numStr, 10, 64)
			if err != nil {
				return 0, err
			}
			return n * item.mult, nil
		}
	}
	return strconv.ParseInt(s, 10, 64)
}
