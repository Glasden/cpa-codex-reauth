package plugin

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestClassifyCodexAuth(t *testing.T) {
	now := time.Now().UTC()

	cases := []struct {
		name  string
		entry HostAuthFileEntry
		want  HealthState
	}{
		{
			name:  "active normal",
			entry: HostAuthFileEntry{Provider: "codex", Status: "active"},
			want:  HealthActive,
		},
		{
			name: "refresh_token_invalidated unavailable",
			entry: HostAuthFileEntry{
				Provider:      "codex",
				Status:        "error",
				Unavailable:   true,
				StatusMessage: `token refresh failed with status 401: {"error":{"code":"refresh_token_invalidated"}}`,
			},
			want: HealthNeedsReauth,
		},
		{
			name: "disabled by invalid_grant",
			entry: HostAuthFileEntry{
				Provider:      "codex",
				Status:        "disabled",
				Disabled:      true,
				StatusMessage: "invalid_grant: refresh token revoked",
			},
			want: HealthNeedsReauth,
		},
		{
			name: "manually disabled without auth error",
			entry: HostAuthFileEntry{
				Provider: "codex",
				Status:   "disabled",
				Disabled: true,
			},
			want: HealthDisabled,
		},
		{
			name: "transient 502 overload cooling",
			entry: HostAuthFileEntry{
				Provider:       "codex",
				Status:         "active",
				Unavailable:    true,
				NextRetryAfter: now.Add(3 * time.Minute),
				StatusMessage:  "server_is_overloaded",
			},
			want: HealthCooling,
		},
		{
			name: "deactivated account excluded from reauth",
			entry: HostAuthFileEntry{
				Provider:      "codex",
				Status:        "error",
				Unavailable:   true,
				StatusMessage: "account_deactivated",
			},
			want: HealthDeactivated,
		},
		{
			name: "terminal error without retry timestamp",
			entry: HostAuthFileEntry{
				Provider:    "codex",
				Status:      "error",
				Unavailable: true,
			},
			want: HealthNeedsReauth,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, _ := ClassifyCodexAuth(tc.entry, now)
			if got != tc.want {
				t.Fatalf("got %s, want %s", got, tc.want)
			}
		})
	}
}

func TestParseAccountLines(t *testing.T) {
	raw := `
# comment
Alice@iCloud.com----pass-1----JBSWY3DPEHPK3PXP----extra-ignored
bob@icloud.com|secret2|otpauth://totp/OpenAI:bob@icloud.com?secret=jbswy3dp%20ehpk3pxp&issuer=OpenAI
charlie@icloud.com----no2fapass
invalid-line
alice@icloud.com----dup----JBSWY3DPEHPK3PXP
`
	creds, errs := ParseAccountLines(raw)
	if len(creds) != 3 {
		t.Fatalf("expected 3 creds, got %d (errs=%v)", len(creds), errs)
	}
	if creds[0].Email != "alice@icloud.com" || creds[0].Password != "pass-1" || creds[0].TOTPSecret != "JBSWY3DPEHPK3PXP" {
		t.Fatalf("unexpected cred[0]: %+v", creds[0])
	}
	if creds[1].Email != "bob@icloud.com" || creds[1].TOTPSecret != "JBSWY3DPEHPK3PXP" {
		t.Fatalf("unexpected cred[1]: %+v", creds[1])
	}
	if creds[2].Email != "charlie@icloud.com" || creds[2].TOTPSecret != "" {
		t.Fatalf("unexpected cred[2]: %+v", creds[2])
	}
	if len(errs) != 2 {
		t.Fatalf("expected 2 parse errors (invalid + duplicate), got %v", errs)
	}
}

func TestMergeCodexAuthJSONPreservesUserFields(t *testing.T) {
	existing := map[string]any{
		"type":          "codex",
		"email":         "demo@icloud.com",
		"priority":      5,
		"note":          "my primary team account",
		"proxy_url":     "http://127.0.0.1:17890",
		"disabled":      true,
		"access_token":  "old-access",
		"refresh_token": "old-refresh",
	}
	fresh := map[string]any{
		"type":               "codex",
		"email":              "demo@icloud.com",
		"account_id":         "00000000-0000-4000-8000-000000000002",
		"chatgpt_account_id": "00000000-0000-4000-8000-000000000002",
		"plan_type":          "team",
		"access_token":       "new-access",
		"refresh_token":      "new-refresh",
		"id_token":           "new-id",
		"expired":            "2026-12-20T00:00:00Z",
	}
	merged, err := MergeCodexAuthJSON(existing, fresh, "demo@icloud.com")
	if err != nil {
		t.Fatalf("merge failed: %v", err)
	}
	if merged["priority"] != 5 || merged["note"] != "my primary team account" || merged["proxy_url"] != "http://127.0.0.1:17890" {
		t.Fatalf("user fields were not preserved: %+v", merged)
	}
	if merged["disabled"] != false {
		t.Fatalf("expected disabled=false after reauth, got %v", merged["disabled"])
	}
	if merged["access_token"] != "new-access" || merged["refresh_token"] != "new-refresh" {
		t.Fatalf("tokens not updated: %+v", merged)
	}
}

func TestEndToEndManualReauthFlow(t *testing.T) {
	var workerMu sync.Mutex
	var lastPreferredAccountID string
	var consumed bool

	workerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Worker-Token") != "tok-test" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/health":
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "version": "0.1.0"})
		case r.Method == http.MethodPost && r.URL.Path == "/jobs":
			var payload WorkerReauthPayload
			_ = json.NewDecoder(r.Body).Decode(&payload)
			workerMu.Lock()
			lastPreferredAccountID = payload.PreferredAccountID
			workerMu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "job_id": "job-1", "status": "running"})
		case r.Method == http.MethodGet && r.URL.Path == "/jobs/job-1":
			if r.URL.Query().Get("consume") == "1" {
				workerMu.Lock()
				consumed = true
				workerMu.Unlock()
			}
			_ = json.NewEncoder(w).Encode(WorkerJobSnapshot{
				JobID:     "job-1",
				Email:     "team@icloud.com",
				Status:    "done",
				Step:      "done",
				StepLabel: "登录成功",
				OK:        true,
				PlanType:  "team",
				AccountID: "00000000-0000-4000-8000-000000000002",
				CPA: map[string]any{
					"type":               "codex",
					"email":              "team@icloud.com",
					"account_id":         "00000000-0000-4000-8000-000000000002",
					"chatgpt_account_id": "00000000-0000-4000-8000-000000000002",
					"plan_type":          "team",
					"access_token":       "fresh-access",
					"refresh_token":      "fresh-refresh",
					"id_token":           "fresh-id",
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer workerSrv.Close()

	var hostMu sync.Mutex
	var savedName string
	var savedPayload map[string]any
	var cooldownResetIndex string

	app := NewApp()
	app.SetHostCaller(func(method string, payload any) (json.RawMessage, error) {
		switch method {
		case hostAuthList:
			raw, _ := json.Marshal(hostAuthListResponse{
				Files: []HostAuthFileEntry{
					{
						ID:            "auth-1",
						AuthIndex:     "idx-1",
						Name:          "team@icloud.com----cpa.json",
						Provider:      "codex",
						Type:          "codex",
						Email:         "team@icloud.com",
						Status:        "error",
						Unavailable:   true,
						StatusMessage: "refresh_token_invalidated",
					},
				},
			})
			return raw, nil
		case hostAuthGet:
			raw, _ := json.Marshal(hostAuthGetResponse{
				AuthIndex: "idx-1",
				Name:      "team@icloud.com----cpa.json",
				JSON: json.RawMessage(`{
					"type": "codex",
					"email": "team@icloud.com",
					"account_id": "00000000-0000-4000-8000-000000000002",
					"plan_type": "team",
					"priority": 7,
					"access_token": "old",
					"refresh_token": "old"
				}`),
			})
			return raw, nil
		case hostAuthSave:
			b, _ := json.Marshal(payload)
			var req hostAuthSaveRequest
			_ = json.Unmarshal(b, &req)
			var parsed map[string]any
			_ = json.Unmarshal(req.JSON, &parsed)
			hostMu.Lock()
			savedName = req.Name
			savedPayload = parsed
			hostMu.Unlock()
			raw, _ := json.Marshal(hostAuthSaveResponse{Name: req.Name, Path: "/app/data/" + req.Name})
			return raw, nil
		case hostRoutingResetCooldown:
			b, _ := json.Marshal(payload)
			var req map[string]string
			_ = json.Unmarshal(b, &req)
			hostMu.Lock()
			cooldownResetIndex = req["auth_index"]
			hostMu.Unlock()
			return json.RawMessage(`{}`), nil
		case hostLog:
			return json.RawMessage(`{}`), nil
		default:
			return json.RawMessage(`{}`), nil
		}
	})

	statePath := filepath.Join(t.TempDir(), "state.json")
	cfgYAML := "enabled: true\nworker_url: " + workerSrv.URL + "\nworker_token: tok-test\nstate_file: " + statePath + "\nmin_interval_seconds: 0\n"
	lifecycleReq, _ := json.Marshal(LifecycleRequest{ConfigYAML: []byte(cfgYAML)})
	regRaw, err := app.HandleMethod(MethodPluginRegister, lifecycleReq)
	if err != nil {
		t.Fatalf("register failed: %v", err)
	}
	var regEnv Envelope
	if err := json.Unmarshal(regRaw, &regEnv); err != nil || !regEnv.OK {
		t.Fatalf("invalid register envelope: %s", string(regRaw))
	}
	var reg Registration
	if err := json.Unmarshal(regEnv.Result, &reg); err != nil {
		t.Fatalf("decode registration: %v", err)
	}
	if reg.Metadata.Name == "" || reg.Metadata.Version == "" || reg.Metadata.Author == "" || reg.Metadata.GitHubRepository == "" || !reg.Capabilities.ManagementAPI {
		t.Fatalf("invalid plugin registration metadata/capabilities: %+v", reg)
	}
	defer app.Shutdown()

	// Import credentials via management API.
	impBody, _ := json.Marshal(map[string]string{"text": "team@icloud.com----mypass----JBSWY3DPEHPK3PXP"})
	impResp := app.handleImportCredentials(ManagementRequest{Method: http.MethodPost, Body: impBody})
	if impResp.StatusCode != http.StatusOK {
		t.Fatalf("import failed: %d %s", impResp.StatusCode, string(impResp.Body))
	}

	// Ensure credentials endpoint never exposes password or totp_secret.
	listResp := app.handleListCredentials(ManagementRequest{Method: http.MethodGet})
	if string(listResp.Body) == "" || jsonContains(listResp.Body, "mypass") || jsonContains(listResp.Body, "JBSWY3DPEHPK3PXP") {
		t.Fatalf("credentials list leaked secrets: %s", string(listResp.Body))
	}

	// Trigger manual reauth.
	reauthBody, _ := json.Marshal(map[string]string{"auth_index": "idx-1"})
	reauthResp := app.handleReauth(ManagementRequest{Method: http.MethodPost, Body: reauthBody})
	if reauthResp.StatusCode != http.StatusOK {
		t.Fatalf("reauth trigger failed: %d %s", reauthResp.StatusCode, string(reauthResp.Body))
	}

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		hostMu.Lock()
		done := savedName != "" && cooldownResetIndex == "idx-1"
		hostMu.Unlock()
		if done {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}

	hostMu.Lock()
	defer hostMu.Unlock()
	if savedName != "team@icloud.com----cpa.json" {
		t.Fatalf("expected saved file team@icloud.com----cpa.json, got %q", savedName)
	}
	if savedPayload["access_token"] != "fresh-access" || savedPayload["refresh_token"] != "fresh-refresh" {
		t.Fatalf("unexpected saved payload: %+v", savedPayload)
	}
	if savedPayload["priority"] != float64(7) {
		t.Fatalf("priority not preserved: %+v", savedPayload["priority"])
	}
	if cooldownResetIndex != "idx-1" {
		t.Fatalf("expected cooldown reset for idx-1, got %q", cooldownResetIndex)
	}

	workerMu.Lock()
	defer workerMu.Unlock()
	if lastPreferredAccountID != "00000000-0000-4000-8000-000000000002" {
		t.Fatalf("expected preferred_account_id passed to worker, got %q", lastPreferredAccountID)
	}
	if !consumed {
		t.Fatalf("expected worker job to be consumed after completion")
	}
}

func TestBatchImportAndNewAccountLogin(t *testing.T) {
	var mu sync.Mutex
	var receivedPayloads []WorkerReauthPayload
	var savedFiles []string

	workerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/jobs":
			var p WorkerReauthPayload
			_ = json.NewDecoder(r.Body).Decode(&p)
			mu.Lock()
			receivedPayloads = append(receivedPayloads, p)
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "job_id": "job-" + p.Email, "status": "running"})
		case r.Method == http.MethodGet:
			email := r.URL.Path[len("/jobs/job-"):]
			_ = json.NewEncoder(w).Encode(WorkerJobSnapshot{
				JobID:     "job-" + email,
				Email:     email,
				Status:    "done",
				Step:      "done",
				OK:        true,
				PlanType:  "team",
				AccountID: "ws-team-1",
				CPA: map[string]any{
					"type":          "codex",
					"email":         email,
					"account_id":    "ws-team-1",
					"plan_type":     "team",
					"access_token":  "acc-" + email,
					"refresh_token": "ref-" + email,
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer workerSrv.Close()

	app := NewApp()
	app.SetHostCaller(func(method string, payload any) (json.RawMessage, error) {
		switch method {
		case hostAuthList:
			raw, _ := json.Marshal(hostAuthListResponse{
				Files: []HostAuthFileEntry{
					{
						ID:        "existing-1",
						AuthIndex: "idx-exist",
						Name:      "existing@icloud.com----cpa.json",
						Provider:  "codex",
						Type:      "codex",
						Email:     "existing@icloud.com",
						Status:    "active",
					},
				},
			})
			return raw, nil
		case hostAuthSave:
			b, _ := json.Marshal(payload)
			var req hostAuthSaveRequest
			_ = json.Unmarshal(b, &req)
			mu.Lock()
			savedFiles = append(savedFiles, req.Name)
			mu.Unlock()
			raw, _ := json.Marshal(hostAuthSaveResponse{Name: req.Name, Path: "/app/data/" + req.Name})
			return raw, nil
		default:
			return json.RawMessage(`{}`), nil
		}
	})

	statePath := filepath.Join(t.TempDir(), "state.json")
	cfgYAML := "enabled: true\nworker_url: " + workerSrv.URL + "\nstate_file: " + statePath + "\nmin_interval_seconds: 0\n"
	lifecycleReq, _ := json.Marshal(LifecycleRequest{ConfigYAML: []byte(cfgYAML)})
	if _, err := app.HandleMethod(MethodPluginRegister, lifecycleReq); err != nil {
		t.Fatalf("register failed: %v", err)
	}
	defer app.Shutdown()

	// 1) Batch import with login_missing=true: should queue ONLY brandnew@icloud.com, skip existing@icloud.com.
	impBody, _ := json.Marshal(map[string]any{
		"text":          "existing@icloud.com----p1----JBSWY3DPEHPK3PXP\nbrandnew@icloud.com----p2----JBSWY3DPEHPK3PXP\n",
		"login_missing": true,
		"prefer_team":   true,
	})
	impResp := app.handleImportCredentials(ManagementRequest{Method: http.MethodPost, Body: impBody})
	if impResp.StatusCode != http.StatusOK {
		t.Fatalf("batch import failed: %d %s", impResp.StatusCode, string(impResp.Body))
	}
	var impResult struct {
		Queued  []string `json:"queued"`
		Skipped []string `json:"skipped"`
	}
	_ = json.Unmarshal(impResp.Body, &impResult)
	if len(impResult.Queued) != 1 || impResult.Queued[0] != "brandnew@icloud.com" {
		t.Fatalf("expected only brandnew@icloud.com queued, got queued=%v skipped=%v", impResult.Queued, impResult.Skipped)
	}

	// 2) Import a second new account WITHOUT login_missing, then trigger via POST /reauth with allow_new=true.
	imp2Body, _ := json.Marshal(map[string]any{"text": "secondnew@icloud.com----p3----JBSWY3DPEHPK3PXP"})
	if r := app.handleImportCredentials(ManagementRequest{Method: http.MethodPost, Body: imp2Body}); r.StatusCode != http.StatusOK {
		t.Fatalf("second import failed: %d", r.StatusCode)
	}
	reauthBody, _ := json.Marshal(map[string]any{"email": "secondnew@icloud.com", "allow_new": true})
	if r := app.handleReauth(ManagementRequest{Method: http.MethodPost, Body: reauthBody}); r.StatusCode != http.StatusOK {
		t.Fatalf("allow_new reauth failed: %d %s", r.StatusCode, string(r.Body))
	}

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(savedFiles)
		mu.Unlock()
		if n >= 2 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(savedFiles) != 2 {
		t.Fatalf("expected 2 saved new auth files, got %v", savedFiles)
	}
	for _, p := range receivedPayloads {
		if p.PreferredPlanType != "prefer_team" {
			t.Fatalf("expected preferred_plan_type=prefer_team for %s, got %q", p.Email, p.PreferredPlanType)
		}
	}
}

func jsonContains(raw []byte, needle string) bool {
	return len(needle) > 0 && string(raw) != "" && (func() bool {
		for i := 0; i+len(needle) <= len(raw); i++ {
			if string(raw[i:i+len(needle)]) == needle {
				return true
			}
		}
		return false
	})()
}
