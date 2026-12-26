package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"

	"kumafs/internal/adminapi"
	"kumafs/internal/backend"
	"kumafs/internal/config"
	"kumafs/internal/s3api"
	"kumafs/internal/sftpapi"
	"kumafs/internal/store"
	"kumafs/internal/uploader"
	"kumafs/internal/vfs"
	"kumafs/internal/webdavapi"
)

var Version = "0.1.0"

func main() {
	cmd, configPath, err := parseCLIArgs(os.Args[1:])
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n\n", err)
		printUsage()
		os.Exit(1)
	}

	switch cmd {
	case "version", "-v", "--version":
		fmt.Printf("KumaFS %s\n", Version)
	case "help", "-h", "--help":
		printUsage()
	case "reset-admin":
		if err := runResetAdmin(configPath); err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			os.Exit(1)
		}
	case "serve":
		if err := runServe(configPath); err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			os.Exit(1)
		}
	default:
		fmt.Fprintf(os.Stderr, "Unknown command: %s\n\n", cmd)
		printUsage()
		os.Exit(1)
	}
}

func parseCLIArgs(args []string) (cmd, configPath string, err error) {
	cmd = "serve"
	cmdSet := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-c" || a == "--config":
			if i+1 >= len(args) {
				return "", "", fmt.Errorf("flag %s requires a file path", a)
			}
			configPath = args[i+1]
			i++
		case strings.HasPrefix(a, "-c="):
			configPath = strings.TrimPrefix(a, "-c=")
		case strings.HasPrefix(a, "--config="):
			configPath = strings.TrimPrefix(a, "--config=")
		default:
			if !cmdSet {
				cmd = a
				cmdSet = true
			} else {
				return "", "", fmt.Errorf("unexpected argument: %s", a)
			}
		}
	}
	return cmd, configPath, nil
}

func printUsage() {
	fmt.Println(`KumaFS — Universal Storage Gateway (Embedded Rclone + S3/WebDAV/SFTP + MD3 WebAdmin)

Usage:
  kumafs [-c config.toml] serve         Start all gateway services and WebAdmin (default)
  kumafs [-c config.toml] reset-admin   Reset admin password to config/env ADMIN_PASSWORD
  kumafs version                        Print version

Flags:
  -c, --config <path>   Path to TOML config file (auto-discovers ./config.toml or /data/config.toml)`)
}

func runResetAdmin(configPath string) error {
	cfg, err := config.Load(configPath)
	if err != nil {
		return err
	}
	st, err := store.OpenWithConfig(cfg.DBDriver, cfg.DBDSN, cfg.DBPath(), cfg.DBMaxOpenConns, cfg.DBMaxIdleConns)
	if err != nil {
		return err
	}
	defer st.Close()
	hash, err := bcrypt.GenerateFromPassword([]byte(cfg.AdminPassword), bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	if err := st.UpsertAdminUser(context.Background(), cfg.AdminUser, string(hash)); err != nil {
		return err
	}
	fmt.Printf("Admin user %q password reset successfully.\n", cfg.AdminUser)
	return nil
}

func runServe(configPath string) error {
	cfg, err := config.Load(configPath)
	if err != nil {
		return err
	}
	logger := newLogger(cfg.LogLevel)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	st, err := store.OpenWithConfig(cfg.DBDriver, cfg.DBDSN, cfg.DBPath(), cfg.DBMaxOpenConns, cfg.DBMaxIdleConns)
	if err != nil {
		return err
	}
	defer st.Close()

	if err := bootstrap(ctx, cfg, st, logger); err != nil {
		return err
	}

	var mpStore store.MultipartStore = store.NewSQLMultipartStore(st)
	if cfg.RedisEnabled {
		rs, rerr := store.NewRedisMultipartStore(cfg.RedisAddr, cfg.RedisPassword, cfg.RedisDB, cfg.RedisPrefix, cfg.UploadPartTTL)
		if rerr != nil {
			return fmt.Errorf("init redis multipart metadata store: %w", rerr)
		}
		defer rs.Close()
		mpStore = rs
		logger.Info("enabled redis multipart metadata store (metadata only, payload stays on temp disk)", "addr", cfg.RedisAddr, "db", cfg.RedisDB, "prefix", cfg.RedisPrefix)
	}

	quota := store.NewDiskQuota(cfg.TempSoftLimitBytes, cfg.TempHardLimitBytes)
	bm, err := backend.NewManager(cfg.RcloneConfPath(), cfg.TempDir, st, quota, logger)
	if err != nil {
		return err
	}
	metrics := vfs.NewMetrics(st)
	defer metrics.Close()

	rbac := vfs.NewRBAC(st)
	router := vfs.NewRouter(st, bm, rbac, metrics)

	upMgr, err := uploader.NewManager(cfg, mpStore, quota, router, logger)
	if err != nil {
		return err
	}
	defer upMgr.Close()

	s3Srv := s3api.NewServer(cfg, st, router, upMgr, logger)
	adminSrv, err := adminapi.NewServer(Version, cfg, st, router, s3Srv, quota, mpStore.BackendName(), logger)
	if err != nil {
		return err
	}

	httpServers := []*http.Server{
		{
			Addr:              cfg.AdminListen,
			Handler:           adminSrv,
			ReadHeaderTimeout: 30 * time.Second,
			IdleTimeout:       120 * time.Second,
		},
		{
			Addr:              cfg.S3Listen,
			Handler:           s3Srv,
			ReadHeaderTimeout: 30 * time.Second,
			IdleTimeout:       120 * time.Second,
		},
	}

	if cfg.WebDAVListen != "" {
		davSrv := webdavapi.NewServer(router, quota, cfg.TempDir, logger)
		httpServers = append(httpServers, &http.Server{
			Addr:              cfg.WebDAVListen,
			Handler:           davSrv,
			ReadHeaderTimeout: 30 * time.Second,
			IdleTimeout:       120 * time.Second,
		})
	}

	errCh := make(chan error, 4)

	labels := []string{"admin", "s3", "webdav"}
	for i, srv := range httpServers {
		name := labels[i]
		srv := srv
		go func() {
			logger.Info(fmt.Sprintf("kumafs %s server listening", name), "addr", srv.Addr)
			if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- fmt.Errorf("%s server: %w", name, err)
			}
		}()
	}

	var sftpSrv *sftpapi.Server
	if cfg.SFTPListen != "" {
		sftpSrv, err = sftpapi.NewServer(cfg.SFTPListen, cfg.SSHHostKeyPath(), cfg.TempDir, router, quota, logger)
		if err != nil {
			return fmt.Errorf("init sftp server: %w", err)
		}
		go func() {
			if err := sftpSrv.ListenAndServe(ctx); err != nil {
				errCh <- fmt.Errorf("sftp server: %w", err)
			}
		}()
	}

	logger.Info("KumaFS ready",
		"version", Version,
		"db_driver", st.Driver(),
		"multipart_store", mpStore.BackendName(),
		"admin", cfg.AdminListen,
		"s3", cfg.S3Listen,
		"webdav", cfg.WebDAVListen,
		"sftp", cfg.SFTPListen,
		"s3_base_domains", strings.Join(cfg.S3BaseDomains, ","),
	)

	select {
	case <-ctx.Done():
		logger.Info("shutting down KumaFS gracefully...")
	case err := <-errCh:
		logger.Error("server exited unexpectedly", "err", err)
		stop()
		return err
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	for _, srv := range httpServers {
		_ = srv.Shutdown(shutdownCtx)
	}
	if sftpSrv != nil {
		_ = sftpSrv.Close()
	}
	return nil
}

func bootstrap(ctx context.Context, cfg *config.Config, st *store.Store, logger *slog.Logger) error {
	adminCount, err := st.CountAdminUsers(ctx)
	if err != nil {
		return err
	}
	if adminCount == 0 {
		hash, err := bcrypt.GenerateFromPassword([]byte(cfg.AdminPassword), bcrypt.DefaultCost)
		if err != nil {
			return err
		}
		if err := st.UpsertAdminUser(ctx, cfg.AdminUser, string(hash)); err != nil {
			return err
		}
		logger.Info("bootstrapped initial admin account", "username", cfg.AdminUser, "hint", "change password in WebAdmin Settings after first login")
	}

	if !cfg.BootstrapLocal {
		return nil
	}
	chCount, err := st.CountChannels(ctx)
	if err != nil || chCount > 0 {
		return err
	}

	ownerID := ""
	if adm, err := st.GetAdminUser(ctx, cfg.AdminUser); err == nil && adm != nil {
		ownerID = adm.ID
	} else if pid, err := st.GetPrimaryAdminID(ctx); err == nil {
		ownerID = pid
	}

	localDir := cfg.DefaultStorageDir()
	_ = os.MkdirAll(localDir, 0o755)
	ch := &store.Channel{
		ID:        uuid.NewString(),
		OwnerID:   ownerID,
		Name:      "local-default",
		Provider:  "local",
		RootPath:  localDir,
		Config:    map[string]string{},
		Enabled:   true,
		Status:    "healthy",
		StatusMsg: "bootstrapped local storage",
	}
	if err := st.CreateChannel(ctx, ch); err != nil {
		return err
	}
	m := &store.Mount{
		ID:          uuid.NewString(),
		OwnerID:     ownerID,
		Bucket:      "default",
		ChannelID:   ch.ID,
		SubPath:     "",
		ReadOnly:    false,
		AutoCreate:  true,
		Enabled:     true,
		Description: "默认本地挂载空间",
	}
	if err := st.CreateMount(ctx, m); err != nil {
		return err
	}

	ak, sk := adminapi.GenerateAKSK()
	cred := &store.Credential{
		ID:          uuid.NewString(),
		OwnerID:     ownerID,
		Name:        "默认全协议凭证",
		AccessKey:   ak,
		SecretKey:   sk,
		Protocols:   []string{"s3", "webdav", "sftp"},
		Permissions: []store.BucketRule{{Bucket: "*", Access: "readwrite"}},
		Enabled:     true,
	}
	if err := st.CreateCredential(ctx, cred); err != nil {
		return err
	}
	logger.Info("bootstrapped default local channel, mount, and credential",
		"channel", ch.Name,
		"path", localDir,
		"bucket", m.Bucket,
		"access_key", ak,
		"note", "view secret key inside WebAdmin Credentials page",
	)
	return nil
}

func newLogger(levelStr string) *slog.Logger {
	var level slog.Level
	switch levelStr {
	case "debug":
		level = slog.LevelDebug
	case "warn":
		level = slog.LevelWarn
	case "error":
		level = slog.LevelError
	default:
		level = slog.LevelInfo
	}
	return slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: level}))
}
