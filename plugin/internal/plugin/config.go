package plugin

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

const (
	DefaultWorkerURL            = "http://127.0.0.1:18319"
	DefaultWorkerTokenFile      = "plugins/cpa-codex-reauth.token"
	DefaultProxyURL             = "http://127.0.0.1:17890"
	DefaultImpersonates         = "chrome124,chrome133a,chrome136,chrome120"
	DefaultStateFile            = "plugins/cpa-codex-reauth-state.json"
	DefaultPollIntervalSeconds  = 60
	DefaultRetryCooldownMinutes = 30
	DefaultMaxAutoAttempts      = 3
	DefaultMinIntervalSeconds   = 5
)

type Config struct {
	Enabled              bool   `yaml:"enabled" json:"enabled"`
	Debug                bool   `yaml:"debug" json:"debug"`
	WorkerURL            string `yaml:"worker_url" json:"worker_url"`
	WorkerToken          string `yaml:"worker_token" json:"-"`
	WorkerTokenFile      string `yaml:"worker_token_file" json:"worker_token_file"`
	ProxyURL             string `yaml:"proxy_url" json:"proxy_url"`
	Impersonates         string `yaml:"impersonates" json:"impersonates"`
	AutoReauth           bool   `yaml:"auto_reauth" json:"auto_reauth"`
	PollIntervalSeconds  int    `yaml:"poll_interval_seconds" json:"poll_interval_seconds"`
	RetryCooldownMinutes int    `yaml:"retry_cooldown_minutes" json:"retry_cooldown_minutes"`
	MaxAutoAttempts      int    `yaml:"max_auto_attempts" json:"max_auto_attempts"`
	MinIntervalSeconds   int    `yaml:"min_interval_seconds" json:"min_interval_seconds"`
	StateFile            string `yaml:"state_file" json:"state_file"`
}

func DefaultConfig() Config {
	return Config{
		Enabled:              false,
		Debug:                false,
		WorkerURL:            DefaultWorkerURL,
		WorkerTokenFile:      DefaultWorkerTokenFile,
		ProxyURL:             DefaultProxyURL,
		Impersonates:         DefaultImpersonates,
		AutoReauth:           false,
		PollIntervalSeconds:  DefaultPollIntervalSeconds,
		RetryCooldownMinutes: DefaultRetryCooldownMinutes,
		MaxAutoAttempts:      DefaultMaxAutoAttempts,
		MinIntervalSeconds:   DefaultMinIntervalSeconds,
		StateFile:            DefaultStateFile,
	}
}

func DecodeConfig(raw []byte) (Config, error) {
	cfg := DefaultConfig()
	if len(bytes.TrimSpace(raw)) > 0 {
		doc := struct {
			Config   `yaml:",inline"`
			Priority int       `yaml:"priority"`
			Store    yaml.Node `yaml:"store"`
		}{Config: cfg}
		dec := yaml.NewDecoder(bytes.NewReader(raw))
		if err := dec.Decode(&doc); err != nil {
			return Config{}, fmt.Errorf("parse plugin config: %w", err)
		}
		if err := dec.Decode(&struct{}{}); err != io.EOF {
			return Config{}, fmt.Errorf("plugin config must be a single YAML document")
		}
		cfg = doc.Config
	}
	return cfg.Normalized(), nil
}

func (c Config) Normalized() Config {
	c.WorkerURL = strings.TrimRight(strings.TrimSpace(c.WorkerURL), "/")
	if c.WorkerURL == "" {
		c.WorkerURL = DefaultWorkerURL
	}
	c.WorkerToken = strings.TrimSpace(c.WorkerToken)
	c.WorkerTokenFile = strings.TrimSpace(c.WorkerTokenFile)
	if c.WorkerTokenFile == "" {
		c.WorkerTokenFile = DefaultWorkerTokenFile
	}
	c.ProxyURL = strings.TrimSpace(c.ProxyURL)
	c.Impersonates = strings.TrimSpace(c.Impersonates)
	if c.Impersonates == "" {
		c.Impersonates = DefaultImpersonates
	}
	c.StateFile = strings.TrimSpace(c.StateFile)
	if c.StateFile == "" {
		c.StateFile = DefaultStateFile
	}
	if c.PollIntervalSeconds < 15 {
		c.PollIntervalSeconds = 15
	}
	if c.RetryCooldownMinutes < 1 {
		c.RetryCooldownMinutes = 1
	}
	if c.MaxAutoAttempts < 1 {
		c.MaxAutoAttempts = 1
	}
	if c.MinIntervalSeconds < 0 {
		c.MinIntervalSeconds = 0
	}
	return c
}

func (c Config) EffectiveWorkerToken() string {
	if c.WorkerToken != "" {
		return c.WorkerToken
	}
	if c.WorkerTokenFile == "" {
		return ""
	}
	raw, err := os.ReadFile(c.WorkerTokenFile)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(raw))
}
