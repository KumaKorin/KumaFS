package backend

import (
	"fmt"
	"sort"
	"strings"
	"sync"
)

// memConfigStorage implements rclone's config.Storage purely in memory so
// decrypted channel secrets and OAuth tokens are never written to rclone.conf on disk.
type memConfigStorage struct {
	mu       sync.RWMutex
	sections map[string]map[string]string
}

func newMemConfigStorage() *memConfigStorage {
	return &memConfigStorage{
		sections: make(map[string]map[string]string),
	}
}

func (s *memConfigStorage) GetSectionList() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]string, 0, len(s.sections))
	for k := range s.sections {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func (s *memConfigStorage) HasSection(section string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, ok := s.sections[section]
	return ok
}

func (s *memConfigStorage) DeleteSection(section string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.sections, section)
}

func (s *memConfigStorage) GetKeyList(section string) []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	m, ok := s.sections[section]
	if !ok {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func (s *memConfigStorage) GetValue(section, key string) (string, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	m, ok := s.sections[section]
	if !ok {
		return "", false
	}
	v, found := m[key]
	return v, found
}

func (s *memConfigStorage) SetValue(section, key, value string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, ok := s.sections[section]
	if !ok {
		m = make(map[string]string)
		s.sections[section] = m
	}
	m[key] = value
}

func (s *memConfigStorage) DeleteKey(section, key string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, ok := s.sections[section]
	if !ok {
		return false
	}
	_, found := m[key]
	delete(m, key)
	return found
}

func (s *memConfigStorage) Load() error { return nil }
func (s *memConfigStorage) Save() error { return nil }

func (s *memConfigStorage) Serialize() (string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	names := make([]string, 0, len(s.sections))
	for k := range s.sections {
		names = append(names, k)
	}
	sort.Strings(names)
	var b strings.Builder
	for i, name := range names {
		if i > 0 {
			b.WriteByte('\n')
		}
		fmt.Fprintf(&b, "[%s]\n", name)
		m := s.sections[name]
		keys := make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Fprintf(&b, "%s = %s\n", k, m[k])
		}
	}
	return b.String(), nil
}
