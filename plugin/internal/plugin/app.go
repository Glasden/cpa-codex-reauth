package plugin

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
)

type App struct {
	hostCaller HostCaller
	store      *StateStore
	worker     *WorkerClient

	cfgMu   sync.RWMutex
	baseCfg Config

	jobsMu     sync.Mutex
	activeJobs map[string]*ActiveJob
	taskQueue  chan queuedTask
	watchWake  chan struct{}

	loopMu      sync.Mutex
	loopStarted bool
	loopCancel  context.CancelFunc
	loopWG      sync.WaitGroup
}

func NewApp() *App {
	return &App{
		store:      NewStateStore(),
		worker:     NewWorkerClient(),
		baseCfg:    DefaultConfig(),
		activeJobs: make(map[string]*ActiveJob),
		taskQueue:  make(chan queuedTask, 64),
		watchWake:  make(chan struct{}, 1),
	}
}

func (a *App) SetHostCaller(caller HostCaller) {
	a.hostCaller = caller
}

func (a *App) effectiveConfig() Config {
	a.cfgMu.RLock()
	base := a.baseCfg
	a.cfgMu.RUnlock()
	return a.store.EffectiveConfig(base)
}

func (a *App) HandleMethod(method string, request []byte) ([]byte, error) {
	switch method {
	case MethodPluginRegister, MethodPluginReconfigure:
		if err := a.configure(request); err != nil {
			return nil, err
		}
		a.startBackgroundLoops()
		return OKEnvelope(a.registration())
	case MethodUsageHandle:
		return a.handleUsage(request)
	case MethodManagementRegister:
		return OKEnvelope(managementRegistration())
	case MethodManagementHandle:
		return a.handleManagement(request)
	default:
		return ErrorEnvelope("unknown_method", "unsupported plugin method: "+method, http.StatusNotFound), nil
	}
}

func (a *App) Shutdown() {
	a.stopBackgroundLoops()
}

func (a *App) configure(raw []byte) error {
	var req LifecycleRequest
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &req); err != nil {
			return fmt.Errorf("parse lifecycle request: %w", err)
		}
	}
	cfg, err := DecodeConfig(req.ConfigYAML)
	if err != nil {
		return err
	}
	if err := a.store.ConfigurePath(cfg.StateFile); err != nil {
		return err
	}
	a.cfgMu.Lock()
	a.baseCfg = cfg
	a.cfgMu.Unlock()
	if cfg.Enabled && a.effectiveConfig().AutoReauth {
		a.triggerWatcherSoon()
	}
	return nil
}

func (a *App) handleUsage(raw []byte) ([]byte, error) {
	if len(raw) > 0 {
		var rec UsageRecord
		if err := json.Unmarshal(raw, &rec); err == nil && IsReauthUsageFailure(rec) {
			cfg := a.effectiveConfig()
			if cfg.Enabled && cfg.AutoReauth {
				a.triggerWatcherSoon()
			}
		}
	}
	return OKEnvelope(map[string]any{})
}

func (a *App) registration() Registration {
	defaults := DefaultConfig()
	return Registration{
		SchemaVersion: SchemaVersion,
		Metadata: Metadata{
			Name:             PluginName,
			Version:          Version,
			Author:           Author,
			GitHubRepository: GitHubRepository,
			Logo:             pluginLogo,
			ConfigFields: []ConfigField{
				{
					Name:        "worker_url",
					Type:        "string",
					Default:     defaults.WorkerURL,
					Description: "Local cpa-reauth-worker HTTP endpoint (loopback only)",
				},
				{
					Name:        "worker_token_file",
					Type:        "string",
					Default:     defaults.WorkerTokenFile,
					Description: "Path to shared worker auth token file",
				},
				{
					Name:        "proxy_url",
					Type:        "string",
					Default:     defaults.ProxyURL,
					Description: "Outbound HTTP/SOCKS5 proxy URL for OpenAI OAuth login",
				},
				{
					Name:        "impersonates",
					Type:        "string",
					Default:     defaults.Impersonates,
					Description: "Comma-separated curl-cffi browser impersonation profiles",
				},
				{
					Name:        "auto_reauth",
					Type:        "boolean",
					Default:     defaults.AutoReauth,
					Description: "Automatically re-login Codex accounts flagged as needing reauth",
				},
				{
					Name:        "poll_interval_seconds",
					Type:        "integer",
					Default:     defaults.PollIntervalSeconds,
					Description: "Background poll interval in seconds",
				},
				{
					Name:        "retry_cooldown_minutes",
					Type:        "integer",
					Default:     defaults.RetryCooldownMinutes,
					Description: "Cooldown minutes after a failed auto-reauth attempt",
				},
				{
					Name:        "max_auto_attempts",
					Type:        "integer",
					Default:     defaults.MaxAutoAttempts,
					Description: "Maximum consecutive auto-reauth failures before pausing",
				},
				{
					Name:        "min_interval_seconds",
					Type:        "integer",
					Default:     defaults.MinIntervalSeconds,
					Description: "Minimum gap in seconds between consecutive logins",
				},
				{
					Name:        "state_file",
					Type:        "string",
					Default:     defaults.StateFile,
					Description: "Path to persistent credentials, overrides, and reauth log JSON file",
				},
			},
		},
		Capabilities: Capabilities{
			UsagePlugin:   true,
			ManagementAPI: true,
		},
	}
}
