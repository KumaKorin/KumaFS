package adminapi

import (
	"bufio"
	"strings"

	"kumafs/internal/backend"
)

type parsedRcloneSection struct {
	Name     string
	Provider string
	RootPath string
	Config   map[string]string
}

// parseRcloneConf parses INI-style rclone.conf text into channel definitions,
// automatically revealing obscured password fields so internal SQLite storage stays uniform plaintext.
func parseRcloneConf(raw string) []parsedRcloneSection {
	var sections []parsedRcloneSection
	var cur *parsedRcloneSection

	flush := func() {
		if cur != nil && cur.Name != "" && cur.Provider != "" {
			pwOpts := backend.PasswordOptionNames(cur.Provider)
			for k, v := range cur.Config {
				if pwOpts[k] && v != "" {
					cur.Config[k] = backend.RevealIfObscured(v)
				}
			}
			sections = append(sections, *cur)
		}
	}

	sc := bufio.NewScanner(strings.NewReader(raw))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			flush()
			name := strings.TrimSpace(line[1 : len(line)-1])
			cur = &parsedRcloneSection{
				Name:   name,
				Config: map[string]string{},
			}
			continue
		}
		if cur == nil {
			continue
		}
		idx := strings.IndexByte(line, '=')
		if idx < 0 {
			continue
		}
		key := strings.TrimSpace(line[:idx])
		val := strings.TrimSpace(line[idx+1:])
		if strings.EqualFold(key, "type") {
			cur.Provider = strings.ToLower(val)
			continue
		}
		if strings.EqualFold(key, "root_path") {
			cur.RootPath = val
			continue
		}
		cur.Config[key] = val
	}
	flush()
	return sections
}
