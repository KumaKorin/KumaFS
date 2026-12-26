package backend

import (
	"context"
	"log/slog"
	"sync"

	"kumafs/internal/store"
)

// sqlMapper implements configmap.Getter and configmap.Setter for a single Channel.
// Passwords (IsPassword == true) are obscured on Get so rclone can Reveal them reliably.
// Set persists refreshed OAuth tokens (or backend-updated keys) straight back to SQLite.
type sqlMapper struct {
	mu           sync.RWMutex
	channelID    string
	channelName  string
	values       map[string]string
	passwordOpts map[string]bool
	store        *store.Store
	logger       *slog.Logger
	onUpdate     func(channelID, key, val string)
}

func newSQLMapper(ch *store.Channel, st *store.Store, logger *slog.Logger, onUpdate func(string, string, string)) *sqlMapper {
	vals := make(map[string]string, len(ch.Config))
	for k, v := range ch.Config {
		vals[k] = v
	}
	return &sqlMapper{
		channelID:    ch.ID,
		channelName:  ch.Name,
		values:       vals,
		passwordOpts: PasswordOptionNames(ch.Provider),
		store:        st,
		logger:       logger,
		onUpdate:     onUpdate,
	}
}

func (m *sqlMapper) Get(key string) (value string, ok bool) {
	m.mu.RLock()
	v, exists := m.values[key]
	m.mu.RUnlock()
	if !exists {
		return "", false
	}
	if m.passwordOpts[key] && v != "" {
		return ObscureValue(v), true
	}
	return v, true
}

func (m *sqlMapper) GetPlain(key string) (value string, ok bool) {
	m.mu.RLock()
	v, exists := m.values[key]
	m.mu.RUnlock()
	return v, exists
}

func (m *sqlMapper) Set(key, value string) {
	storeVal := value
	if m.passwordOpts[key] && value != "" {
		storeVal = RevealIfObscured(value)
	}
	m.mu.Lock()
	m.values[key] = storeVal
	m.mu.Unlock()

	if m.store != nil && m.channelID != "" {
		if err := m.store.UpdateChannelConfigKey(context.Background(), m.channelID, key, storeVal); err != nil {
			if m.logger != nil {
				m.logger.Warn("failed to persist rclone config update", "channel", m.channelName, "key", key, "err", err)
			}
		} else if m.logger != nil && key == "token" {
			m.logger.Info("persisted refreshed oauth token", "channel", m.channelName)
		}
	}
	if m.onUpdate != nil {
		m.onUpdate(m.channelID, key, storeVal)
	}
}
