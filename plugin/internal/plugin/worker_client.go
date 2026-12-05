package plugin

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

type WorkerClient struct {
	httpClient *http.Client
}

func NewWorkerClient() *WorkerClient {
	return &WorkerClient{
		httpClient: &http.Client{
			Timeout: 30 * time.Second,
		},
	}
}

type WorkerHealth struct {
	OK                     bool   `json:"ok"`
	Version                string `json:"version,omitempty"`
	DefaultProxyConfigured bool   `json:"default_proxy_configured,omitempty"`
	Impersonates           string `json:"impersonates,omitempty"`
	Error                  string `json:"error,omitempty"`
}

type WorkerProbeResult struct {
	OK        bool   `json:"ok"`
	Status    int    `json:"status,omitempty"`
	ElapsedMS int64  `json:"elapsed_ms,omitempty"`
	Error     string `json:"error,omitempty"`
}

type WorkerReauthPayload struct {
	Email              string `json:"email"`
	Password           string `json:"password"`
	TOTPSecret         string `json:"totp_secret,omitempty"`
	Proxy              string `json:"proxy,omitempty"`
	Impersonates       string `json:"impersonates,omitempty"`
	TOTPPeriod         int    `json:"totp_period,omitempty"`
	PreferredAccountID string `json:"preferred_account_id,omitempty"`
	PreferredPlanType  string `json:"preferred_plan_type,omitempty"`
}

type WorkerStartJobResponse struct {
	OK     bool   `json:"ok"`
	JobID  string `json:"job_id"`
	Status string `json:"status"`
}

type WorkerStep struct {
	Step    string `json:"step"`
	Message string `json:"message"`
	At      int64  `json:"at"`
}

type WorkerJobSnapshot struct {
	JobID         string         `json:"job_id"`
	Email         string         `json:"email"`
	Status        string         `json:"status"` // running | done | error
	Step          string         `json:"step"`
	StepLabel     string         `json:"step_label"`
	Steps         []WorkerStep   `json:"steps"`
	OK            bool           `json:"ok"`
	PlanType      string         `json:"plan_type,omitempty"`
	AccountID     string         `json:"account_id,omitempty"`
	ExpiresAt     string         `json:"expires_at,omitempty"`
	ElapsedMS     int64          `json:"elapsed_ms,omitempty"`
	CPA           map[string]any `json:"cpa,omitempty"`
	Error         string         `json:"error,omitempty"`
	ErrorCode     string         `json:"error_code,omitempty"`
	PhoneRequired bool           `json:"phone_required,omitempty"`
}

func (c *WorkerClient) doJSON(ctx context.Context, baseURL, token, method, path string, body any, out any) error {
	var bodyReader io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("encode worker request: %w", err)
		}
		bodyReader = bytes.NewReader(encoded)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(baseURL, "/")+path, bodyReader)
	if err != nil {
		return fmt.Errorf("build worker request: %w", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("X-Worker-Token", token)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("worker unreachable: %w", err)
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return fmt.Errorf("read worker response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := strings.TrimSpace(string(raw))
		if len(msg) > 240 {
			msg = msg[:240]
		}
		return fmt.Errorf("worker HTTP %d: %s", resp.StatusCode, msg)
	}
	if out != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			return fmt.Errorf("decode worker response: %w", err)
		}
	}
	return nil
}

func (c *WorkerClient) Health(ctx context.Context, cfg Config) WorkerHealth {
	var res WorkerHealth
	if err := c.doJSON(ctx, cfg.WorkerURL, cfg.EffectiveWorkerToken(), http.MethodGet, "/health", nil, &res); err != nil {
		return WorkerHealth{OK: false, Error: err.Error()}
	}
	return res
}

func (c *WorkerClient) Probe(ctx context.Context, cfg Config, proxyOverride string) WorkerProbeResult {
	proxy := strings.TrimSpace(proxyOverride)
	if proxy == "" {
		proxy = cfg.ProxyURL
	}
	var res WorkerProbeResult
	err := c.doJSON(ctx, cfg.WorkerURL, cfg.EffectiveWorkerToken(), http.MethodPost, "/probe", map[string]any{
		"proxy":   proxy,
		"timeout": 20,
	}, &res)
	if err != nil {
		return WorkerProbeResult{OK: false, Error: err.Error()}
	}
	return res
}

func (c *WorkerClient) StartJob(ctx context.Context, cfg Config, payload WorkerReauthPayload) (string, error) {
	var res WorkerStartJobResponse
	if err := c.doJSON(ctx, cfg.WorkerURL, cfg.EffectiveWorkerToken(), http.MethodPost, "/jobs", payload, &res); err != nil {
		return "", err
	}
	if strings.TrimSpace(res.JobID) == "" {
		return "", fmt.Errorf("worker returned empty job_id")
	}
	return res.JobID, nil
}

func (c *WorkerClient) GetJob(ctx context.Context, cfg Config, jobID string, consume bool) (WorkerJobSnapshot, error) {
	path := "/jobs/" + jobID
	if consume {
		path += "?consume=1"
	}
	var snap WorkerJobSnapshot
	if err := c.doJSON(ctx, cfg.WorkerURL, cfg.EffectiveWorkerToken(), http.MethodGet, path, nil, &snap); err != nil {
		return WorkerJobSnapshot{}, err
	}
	return snap, nil
}
