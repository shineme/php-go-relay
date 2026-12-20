package relay

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

const (
	RoutingSingle     = "single"
	RoutingRoundRobin = "round_robin"
	RoutingFailover   = "failover"
)

// Profile represents a single remote PHP relay endpoint configuration.
type Profile struct {
	ID                 string `json:"id"`
	Name               string `json:"name"`
	Endpoint           string `json:"endpoint"`
	Secret             string `json:"secret"`
	Encrypt            bool   `json:"encrypt"`
	TimeoutSec         int    `json:"timeout_sec"`
	FollowRedirects    bool   `json:"follow_redirects"`
	InsecureSkipVerify bool   `json:"insecure_skip_verify"`
	Disabled           bool   `json:"disabled,omitempty"`
}

// AppConfig holds all saved profiles, routing rules, and local listener preferences.
type AppConfig struct {
	ActiveProfileID   string        `json:"active_profile_id"`
	ListenAddr        string        `json:"listen_addr"`
	EnableConnectMITM bool          `json:"enable_connect_mitm"`
	RoutingMode       string        `json:"routing_mode"`
	RoutingRules      []RoutingRule `json:"routing_rules,omitempty"`
	Profiles          []Profile     `json:"profiles"`
}

// DefaultConfig returns a starter configuration ready for editing.
func DefaultConfig() AppConfig {
	id := "default-local"
	return AppConfig{
		ActiveProfileID: id,
		ListenAddr:      "127.0.0.1:18080",
		RoutingMode:     RoutingSingle,
		Profiles: []Profile{
			{
				ID:              id,
				Name:            "Local Test Node",
				Endpoint:        "http://127.0.0.1:8080/relay.php",
				Secret:          "",
				Encrypt:         true,
				TimeoutSec:      20,
				FollowRedirects: true,
			},
		},
	}
}

// Validate checks a profile for required fields and sane defaults.
func (p *Profile) Validate() error {
	p.Name = strings.TrimSpace(p.Name)
	p.Endpoint = strings.TrimSpace(p.Endpoint)
	p.Secret = strings.TrimSpace(p.Secret)
	if p.Name == "" {
		return errors.New("profile name is required")
	}
	if p.Endpoint == "" {
		return errors.New("relay endpoint URL is required")
	}
	u, err := url.Parse(p.Endpoint)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return errors.New("endpoint must be a valid http:// or https:// URL")
	}
	if p.Secret == "" {
		return errors.New("shared secret is required")
	}
	if p.TimeoutSec <= 0 {
		p.TimeoutSec = DefaultTimeoutSec
	}
	if p.TimeoutSec > 45 {
		p.TimeoutSec = 45
	}
	if p.ID == "" {
		p.ID = newID()
	}
	return nil
}

// ActiveProfile returns the selected profile or the first available profile.
func (c *AppConfig) ActiveProfile() (Profile, bool) {
	for _, p := range c.Profiles {
		if p.ID == c.ActiveProfileID {
			return p, true
		}
	}
	if len(c.Profiles) > 0 {
		return c.Profiles[0], true
	}
	return Profile{}, false
}

// DefaultConfigPath resolves the OS-standard config file location.
func DefaultConfigPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "php-relay", "config.json"), nil
}

// LoadConfig reads AppConfig from path, returning defaults if the file does not exist.
func LoadConfig(path string) (AppConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return DefaultConfig(), nil
		}
		return AppConfig{}, err
	}
	var cfg AppConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return AppConfig{}, fmt.Errorf("parse config: %w", err)
	}
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = "127.0.0.1:18080"
	}
	cfg.RoutingMode = NormalizeRoutingMode(cfg.RoutingMode)
	if len(cfg.Profiles) == 0 {
		return DefaultConfig(), nil
	}
	if cfg.ActiveProfileID == "" {
		cfg.ActiveProfileID = cfg.Profiles[0].ID
	}
	return cfg, nil
}

// SaveConfig writes AppConfig atomically with restrictive permissions.
func SaveConfig(path string, cfg AppConfig) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// NormalizeRoutingMode ensures routing mode is one of single | round_robin | failover.
func NormalizeRoutingMode(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case RoutingRoundRobin, "rr", "round-robin":
		return RoutingRoundRobin
	case RoutingFailover, "auto":
		return RoutingFailover
	default:
		return RoutingSingle
	}
}

func newID() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return "node-" + hex.EncodeToString(b)
}
