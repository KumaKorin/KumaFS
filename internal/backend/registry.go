package backend

import (
	"fmt"
	"sort"
	"strings"

	"github.com/rclone/rclone/fs"
	"github.com/rclone/rclone/fs/config/obscure"
)

// ProviderMeta adds UI-friendly metadata on top of rclone's fs.RegInfo.
type ProviderMeta struct {
	Title         string
	Category      string // "local" | "cloud" | "object" | "network" | "virtual"
	PrimaryFields []string
	SupportsOAuth bool
	Order         int
}

var curatedProviders = map[string]ProviderMeta{
	"local": {
		Title:         "本地磁盘 (Local)",
		Category:      "local",
		PrimaryFields: []string{},
		Order:         1,
	},
	"s3": {
		Title:         "S3 兼容对象存储",
		Category:      "object",
		PrimaryFields: []string{"provider", "access_key_id", "secret_access_key", "region", "endpoint", "force_path_style"},
		Order:         2,
	},
	"drive": {
		Title:         "Google Drive",
		Category:      "cloud",
		PrimaryFields: []string{"client_id", "client_secret", "scope", "root_folder_id", "team_drive", "token"},
		SupportsOAuth: true,
		Order:         3,
	},
	"onedrive": {
		Title:         "Microsoft OneDrive",
		Category:      "cloud",
		PrimaryFields: []string{"client_id", "client_secret", "region", "drive_id", "drive_type", "token"},
		SupportsOAuth: true,
		Order:         4,
	},
	"googlecloudstorage": {
		Title:         "Google Cloud Storage (GCS)",
		Category:      "object",
		PrimaryFields: []string{"client_id", "client_secret", "project_number", "service_account_file", "service_account_credentials", "location", "bucket_acl", "token"},
		Order:         5,
	},
	"azureblob": {
		Title:         "Azure Blob Storage (ABS)",
		Category:      "object",
		PrimaryFields: []string{"account", "key", "sas_url", "endpoint", "use_msi"},
		Order:         6,
	},
	"webdav": {
		Title:         "WebDAV",
		Category:      "network",
		PrimaryFields: []string{"url", "vendor", "user", "pass", "bearer_token"},
		Order:         7,
	},
	"sftp": {
		Title:         "SFTP / SSH",
		Category:      "network",
		PrimaryFields: []string{"host", "port", "user", "pass", "key_file", "key_pem", "key_file_pass", "shell_type"},
		Order:         8,
	},
	"ftp": {
		Title:         "FTP",
		Category:      "network",
		PrimaryFields: []string{"host", "port", "user", "pass", "tls", "explicit_tls"},
		Order:         9,
	},
	"smb": {
		Title:         "SMB / CIFS",
		Category:      "network",
		PrimaryFields: []string{"host", "port", "user", "pass", "domain"},
		Order:         10,
	},
	"http": {
		Title:         "HTTP (只读)",
		Category:      "network",
		PrimaryFields: []string{"url", "headers"},
		Order:         11,
	},
	"union": {
		Title:         "Union 聚合盘",
		Category:      "virtual",
		PrimaryFields: []string{"upstreams", "action_policy", "create_policy", "search_policy"},
		Order:         12,
	},
	"crypt": {
		Title:         "Crypt 透明加密",
		Category:      "virtual",
		PrimaryFields: []string{"remote", "filename_encryption", "directory_name_encryption", "password", "password2"},
		Order:         13,
	},
	"alias": {
		Title:         "Alias 路径别名",
		Category:      "virtual",
		PrimaryFields: []string{"remote"},
		Order:         14,
	},
}

// OptionExample describes a selectable preset value for an rclone option.
type OptionExample struct {
	Value string `json:"value"`
	Help  string `json:"help"`
}

// OptionSchema describes one backend option exposed to the WebAdmin console.
type OptionSchema struct {
	Name       string          `json:"name"`
	Help       string          `json:"help"`
	Default    string          `json:"default"`
	Type       string          `json:"type"` // "string", "bool", "int", "duration", etc.
	Provider   string          `json:"provider,omitempty"`
	IsPassword bool            `json:"is_password"`
	Sensitive  bool            `json:"sensitive"`
	Required   bool            `json:"required"`
	Advanced   bool            `json:"advanced"`
	Exclusive  bool            `json:"exclusive"`
	Primary    bool            `json:"primary"`
	Examples   []OptionExample `json:"examples,omitempty"`
}

// ProviderSchema describes a registered rclone backend for WebAdmin dynamic forms.
type ProviderSchema struct {
	Name          string         `json:"name"`
	Title         string         `json:"title"`
	Description   string         `json:"description"`
	Category      string         `json:"category"`
	SupportsOAuth bool           `json:"supports_oauth"`
	Options       []OptionSchema `json:"options"`
}

// ListProviders returns schemas for all registered rclone backends, sorted nicely.
func ListProviders() []ProviderSchema {
	out := make([]ProviderSchema, 0, len(fs.Registry))
	for _, ri := range fs.Registry {
		meta, ok := curatedProviders[ri.Name]
		if !ok {
			meta = ProviderMeta{
				Title:    ri.Name,
				Category: "other",
				Order:    99,
			}
		}
		primarySet := make(map[string]struct{}, len(meta.PrimaryFields))
		for _, pf := range meta.PrimaryFields {
			primarySet[pf] = struct{}{}
		}

		opts := make([]OptionSchema, 0, len(ri.Options))
		for _, opt := range ri.Options {
			_, isPrimary := primarySet[opt.Name]
			if len(meta.PrimaryFields) == 0 && !opt.Advanced && opt.Hide&fs.OptionHideConfigurator == 0 {
				isPrimary = false
			}
			// Keep options visible in configurator unless explicitly hidden everywhere
			if opt.Hide == fs.OptionHideBoth {
				continue
			}
			examples := make([]OptionExample, 0, len(opt.Examples))
			for _, ex := range opt.Examples {
				examples = append(examples, OptionExample{
					Value: ex.Value,
					Help:  ex.Help,
				})
			}
			typ := "string"
			switch opt.Default.(type) {
			case bool:
				typ = "bool"
			case int, int64, uint, uint64, fs.SizeSuffix:
				typ = "int"
			}
			opts = append(opts, OptionSchema{
				Name:       opt.Name,
				Help:       strings.TrimSpace(opt.Help),
				Default:    fmt.Sprint(opt.Default),
				Type:       typ,
				Provider:   opt.Provider,
				IsPassword: opt.IsPassword,
				Sensitive:  opt.Sensitive || opt.IsPassword,
				Required:   opt.Required,
				Advanced:   opt.Advanced || !isPrimary,
				Exclusive:  opt.Exclusive,
				Primary:    isPrimary,
				Examples:   examples,
			})
		}

		// Sort primary options in curated order, then remaining alphabetically.
		orderIdx := make(map[string]int, len(meta.PrimaryFields))
		for i, name := range meta.PrimaryFields {
			orderIdx[name] = i
		}
		sort.SliceStable(opts, func(i, j int) bool {
			if opts[i].Primary != opts[j].Primary {
				return opts[i].Primary
			}
			if opts[i].Primary && opts[j].Primary {
				return orderIdx[opts[i].Name] < orderIdx[opts[j].Name]
			}
			return opts[i].Name < opts[j].Name
		})

		out = append(out, ProviderSchema{
			Name:          ri.Name,
			Title:         meta.Title,
			Description:   ri.Description,
			Category:      meta.Category,
			SupportsOAuth: meta.SupportsOAuth,
			Options:       opts,
		})
	}

	sort.Slice(out, func(i, j int) bool {
		oi := 99
		oj := 99
		if m, ok := curatedProviders[out[i].Name]; ok {
			oi = m.Order
		}
		if m, ok := curatedProviders[out[j].Name]; ok {
			oj = m.Order
		}
		if oi != oj {
			return oi < oj
		}
		return out[i].Name < out[j].Name
	})
	return out
}

// PasswordOptionNames returns a set of option names where IsPassword == true for the given provider.
func PasswordOptionNames(provider string) map[string]bool {
	res := map[string]bool{}
	ri, err := fs.Find(provider)
	if err != nil {
		return res
	}
	for _, opt := range ri.Options {
		if opt.IsPassword {
			res[opt.Name] = true
		}
	}
	return res
}

// ObscureValue obscures a plaintext password for rclone.
// Internally KumaFS stores plaintext secrets in SQLite; this ensures rclone receives obscured values.
func ObscureValue(plain string) string {
	if plain == "" {
		return ""
	}
	obs, err := obscure.Obscure(plain)
	if err != nil {
		return plain
	}
	return obs
}

// RevealIfObscured tries to reveal an obscured rclone.conf password; if not valid obscured base64, returns raw.
func RevealIfObscured(val string) string {
	if val == "" {
		return ""
	}
	plain, err := obscure.Reveal(val)
	if err != nil {
		return val
	}
	return plain
}
