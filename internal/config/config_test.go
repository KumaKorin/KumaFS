package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParseBytes(t *testing.T) {
	cases := []struct {
		in   string
		want int64
	}{
		{"512B", 512},
		{"64KiB", 64 * KiB},
		{"16G", 16 * GiB},
		{"18GiB", 18 * GiB},
		{"10MB", 10 * MiB},
		{"2048", 2048},
	}
	for _, tc := range cases {
		got, err := ParseBytes(tc.in)
		if err != nil {
			t.Fatalf("ParseBytes(%q) error: %v", tc.in, err)
		}
		if got != tc.want {
			t.Fatalf("ParseBytes(%q) = %d, want %d", tc.in, got, tc.want)
		}
	}
}

func TestLoadTOMLAndEnvOverride(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.toml")
	content := `
[server]
admin_listen = ":18080"
s3_listen = ":19000"
webdav_listen = "off"

[s3]
region = "ap-northeast-1"
base_domains = ["s3.kuma.dev", "storage.kuma.dev"]

[storage]
temp_soft_limit = "4GiB"
temp_hard_limit = "6GiB"
`
	if err := os.WriteFile(cfgPath, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("S3_REGION", "eu-central-1")
	t.Setenv("S3_BASE_DOMAINS", "override.kuma.dev, second.kuma.dev")

	cfg, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if cfg.AdminListen != ":18080" || cfg.S3Listen != ":19000" {
		t.Fatalf("unexpected listen addrs: %s / %s", cfg.AdminListen, cfg.S3Listen)
	}
	if cfg.WebDAVListen != "" {
		t.Fatalf("expected webdav disabled, got %q", cfg.WebDAVListen)
	}
	if cfg.S3Region != "eu-central-1" {
		t.Fatalf("expected env region override, got %q", cfg.S3Region)
	}
	if len(cfg.S3BaseDomains) != 2 || cfg.S3BaseDomains[0] != "override.kuma.dev" {
		t.Fatalf("unexpected base domains: %v", cfg.S3BaseDomains)
	}
	if cfg.TempSoftLimitBytes != 4*GiB || cfg.TempHardLimitBytes != 6*GiB {
		t.Fatalf("unexpected limits: %d / %d", cfg.TempSoftLimitBytes, cfg.TempHardLimitBytes)
	}
}
