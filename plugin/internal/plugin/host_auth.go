package plugin

import (
	"encoding/json"
	"fmt"
	"strings"
)

type hostAuthListResponse struct {
	Files []HostAuthFileEntry `json:"files"`
}

type hostAuthGetResponse struct {
	AuthIndex string          `json:"auth_index"`
	Name      string          `json:"name,omitempty"`
	Path      string          `json:"path,omitempty"`
	JSON      json.RawMessage `json:"json"`
}

type hostAuthSaveRequest struct {
	Name string          `json:"name"`
	JSON json.RawMessage `json:"json"`
}

type hostAuthSaveResponse struct {
	Name string `json:"name"`
	Path string `json:"path"`
}

func (a *App) listHostAuthFiles() ([]HostAuthFileEntry, error) {
	if a.hostCaller == nil {
		return nil, fmt.Errorf("host caller unavailable")
	}
	raw, err := a.hostCaller(hostAuthList, map[string]any{})
	if err != nil {
		return nil, fmt.Errorf("list host auth files: %w", err)
	}
	var resp hostAuthListResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, fmt.Errorf("parse host auth files: %w", err)
	}
	return resp.Files, nil
}

func (a *App) getHostAuthFile(authIndex string) (string, map[string]any, error) {
	if a.hostCaller == nil {
		return "", nil, fmt.Errorf("host caller unavailable")
	}
	raw, err := a.hostCaller(hostAuthGet, map[string]string{"auth_index": authIndex})
	if err != nil {
		return "", nil, fmt.Errorf("read auth file %s: %w", authIndex, err)
	}
	var resp hostAuthGetResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		return "", nil, fmt.Errorf("parse auth file response: %w", err)
	}
	data := make(map[string]any)
	if len(resp.JSON) > 0 {
		if err := json.Unmarshal(resp.JSON, &data); err != nil {
			return "", nil, fmt.Errorf("parse auth JSON: %w", err)
		}
	}
	return strings.TrimSpace(resp.Name), data, nil
}

func (a *App) saveHostAuthFile(name string, payload map[string]any) (string, error) {
	if a.hostCaller == nil {
		return "", fmt.Errorf("host caller unavailable")
	}
	encoded, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return "", fmt.Errorf("encode auth JSON: %w", err)
	}
	raw, err := a.hostCaller(hostAuthSave, hostAuthSaveRequest{
		Name: name,
		JSON: json.RawMessage(encoded),
	})
	if err != nil {
		return "", fmt.Errorf("save auth file %s: %w", name, err)
	}
	var resp hostAuthSaveResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		return "", nil
	}
	return resp.Path, nil
}

func (a *App) resetHostCooldown(authIndex string) error {
	if a.hostCaller == nil || strings.TrimSpace(authIndex) == "" {
		return nil
	}
	_, err := a.hostCaller(hostRoutingResetCooldown, map[string]string{"auth_index": authIndex})
	return err
}

func (a *App) emitHostLog(level, message string, fields map[string]any) {
	if a.hostCaller == nil {
		return
	}
	req := map[string]any{
		"level":   level,
		"message": "[cpa-codex-reauth] " + message,
	}
	if len(fields) > 0 {
		req["fields"] = fields
	}
	_, _ = a.hostCaller(hostLog, req)
}
