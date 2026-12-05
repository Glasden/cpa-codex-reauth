package plugin

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

const (
	managementBase = "/v0/management/plugins/" + PluginID
	resourceBase   = "/v0/resource/plugins/" + PluginID
	resourceUIPath = "/ui"
)

const (
	routeStatus            = "/status"
	routeReauth            = "/reauth"
	routeReauthDirect      = "/reauth/direct"
	routeCredentials       = "/credentials"
	routeCredentialsImport = "/credentials/import"
	routeSettings          = "/settings"
	routeResetBackoff      = "/reset-backoff"
	routeProbe             = "/probe"
	routeLogs              = "/logs"
)

type managementEndpoint struct {
	method      string
	path        string
	description string
	handle      func(*App, ManagementRequest) ManagementResponse
}

var managementEndpoints = []managementEndpoint{
	{http.MethodGet, routeStatus, "View Codex auth status, worker health, jobs, settings, and history", (*App).handleStatus},
	{http.MethodPost, routeReauth, "Trigger one-click reauth for one account or all accounts needing reauth", (*App).handleReauth},
	{http.MethodPost, routeReauthDirect, "Run a direct reauth using a pasted email----password----2fa line", (*App).handleReauthDirect},
	{http.MethodGet, routeCredentials, "List stored credential emails without secrets", (*App).handleListCredentials},
	{http.MethodPost, routeCredentialsImport, "Batch import or update email----password----2fa credentials", (*App).handleImportCredentials},
	{http.MethodDelete, routeCredentials, "Delete a stored credential by email", (*App).handleDeleteCredential},
	{http.MethodPost, routeSettings, "Update runtime auto-reauth and worker settings", (*App).handleUpdateSettings},
	{http.MethodPost, routeResetBackoff, "Clear failure backoff counters for one or all accounts", (*App).handleResetBackoff},
	{http.MethodPost, routeProbe, "Probe auth.openai.com reachability through worker proxy", (*App).handleProbe},
	{http.MethodDelete, routeLogs, "Clear reauth history logs", (*App).handleClearLogs},
}

func managementRegistration() ManagementRegistrationResponse {
	reg := ManagementRegistrationResponse{
		Routes: make([]ManagementRoute, 0, len(managementEndpoints)),
		Resources: []ResourceRoute{
			{
				Path:        resourceBase + resourceUIPath,
				Menu:        MenuLabel,
				Description: MenuDescription,
			},
		},
	}
	for _, ep := range managementEndpoints {
		reg.Routes = append(reg.Routes, ManagementRoute{
			Method:      ep.method,
			Path:        managementBase + ep.path,
			Description: ep.description,
		})
	}
	return reg
}

func (a *App) handleManagement(raw []byte) ([]byte, error) {
	var req ManagementRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return nil, fmt.Errorf("parse management request: %w", err)
	}
	path := strings.TrimRight(req.Path, "/")
	if path == "" {
		path = req.Path
	}

	if req.Method == http.MethodGet && (path == resourceBase+resourceUIPath || path == resourceUIPath) {
		return OKEnvelope(ManagementResponse{
			StatusCode: http.StatusOK,
			Headers: http.Header{
				"Content-Type":           []string{"text/html; charset=utf-8"},
				"Cache-Control":          []string{"private, no-store"},
				"Pragma":                 []string{"no-cache"},
				"Referrer-Policy":        []string{"no-referrer"},
				"X-Content-Type-Options": []string{"nosniff"},
				"Content-Security-Policy": []string{
					"default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'self'",
				},
			},
			Body: uiHTML,
		})
	}

	if strings.HasPrefix(path, managementBase+"/") {
		suffix := strings.TrimPrefix(path, managementBase)
		for _, ep := range managementEndpoints {
			if req.Method == ep.method && suffix == ep.path {
				return OKEnvelope(ep.handle(a, req))
			}
		}
	}
	return OKEnvelope(jsonError(http.StatusNotFound, "not_found", "route not found: "+req.Method+" "+req.Path))
}

type AccountView struct {
	AuthIndex      string        `json:"auth_index"`
	ID             string        `json:"id"`
	Name           string        `json:"name"`
	Email          string        `json:"email"`
	PlanType       string        `json:"plan_type,omitempty"`
	AccountID      string        `json:"account_id,omitempty"`
	CPAStatus      string        `json:"cpa_status"`
	StatusMessage  string        `json:"status_message,omitempty"`
	Disabled       bool          `json:"disabled"`
	Unavailable    bool          `json:"unavailable"`
	Health         HealthState   `json:"health"`
	HealthReason   string        `json:"health_reason,omitempty"`
	LastRefresh    time.Time     `json:"last_refresh,omitempty"`
	NextRetryAfter time.Time     `json:"next_retry_after,omitempty"`
	HasCredential  bool          `json:"has_credential"`
	HasTOTP        bool          `json:"has_totp"`
	Backoff        *BackoffState `json:"backoff,omitempty"`
	ActiveJob      *ActiveJob    `json:"active_job,omitempty"`
}

func (a *App) handleStatus(_ ManagementRequest) ManagementResponse {
	cfg := a.effectiveConfig()
	now := time.Now().UTC()

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	workerHealth := a.worker.Health(ctx, cfg)
	cancel()

	entries, errList := a.listHostAuthFiles()
	activeJobs := a.activeJobsSnapshot()
	jobByAuth := make(map[string]ActiveJob, len(activeJobs))
	jobByEmail := make(map[string]ActiveJob, len(activeJobs))
	for _, j := range activeJobs {
		if j.AuthIndex != "" {
			jobByAuth[j.AuthIndex] = j
		}
		if j.Email != "" {
			jobByEmail[j.Email] = j
		}
	}

	accounts := make([]AccountView, 0)
	summary := map[string]int{
		"total":        0,
		"active":       0,
		"needs_reauth": 0,
		"cooling":      0,
		"disabled":     0,
		"deactivated":  0,
		"bound":        0,
		"running":      len(activeJobs),
	}

	for _, entry := range entries {
		if !IsCodexAuth(entry) {
			continue
		}
		health, reason := ClassifyCodexAuth(entry, now)
		email := normalizeEmail(entry.Email)
		cred, hasCred := a.store.GetCredential(email)
		backoff := a.store.GetBackoff(email)
		var backoffPtr *BackoffState
		if backoff.ConsecutiveFailures > 0 || !backoff.LastAttemptAt.IsZero() || !backoff.LastSuccessAt.IsZero() || backoff.AutoPaused {
			bCopy := backoff
			backoffPtr = &bCopy
		}

		var activeJobPtr *ActiveJob
		if j, ok := jobByAuth[entry.AuthIndex]; ok {
			jCopy := j
			activeJobPtr = &jCopy
		} else if email != "" {
			if j, ok := jobByEmail[email]; ok {
				jCopy := j
				activeJobPtr = &jCopy
			}
		}

		planType := ""
		accountID := ""
		if _, data, errGet := a.getHostAuthFile(entry.AuthIndex); errGet == nil {
			planType = firstNonEmptyString(data["plan_type"], data["chatgpt_plan_type"])
			accountID = firstNonEmptyString(data["account_id"], data["chatgpt_account_id"])
		}

		accounts = append(accounts, AccountView{
			AuthIndex:      entry.AuthIndex,
			ID:             entry.ID,
			Name:           entry.Name,
			Email:          email,
			PlanType:       planType,
			AccountID:      accountID,
			CPAStatus:      entry.Status,
			StatusMessage:  entry.StatusMessage,
			Disabled:       entry.Disabled,
			Unavailable:    entry.Unavailable,
			Health:         health,
			HealthReason:   reason,
			LastRefresh:    entry.LastRefresh,
			NextRetryAfter: entry.NextRetryAfter,
			HasCredential:  hasCred,
			HasTOTP:        hasCred && strings.TrimSpace(cred.TOTPSecret) != "",
			Backoff:        backoffPtr,
			ActiveJob:      activeJobPtr,
		})

		summary["total"]++
		summary[string(health)]++
		if hasCred {
			summary["bound"]++
		}
	}

	payload := map[string]any{
		"plugin": map[string]any{
			"id":      PluginID,
			"version": Version,
			"enabled": cfg.Enabled,
		},
		"worker":      workerHealth,
		"settings":    cfg,
		"summary":     summary,
		"accounts":    accounts,
		"credentials": a.store.ListCredentialSummaries(),
		"active_jobs": activeJobs,
		"history":     a.store.History(),
	}
	if errList != nil {
		payload["host_error"] = errList.Error()
	}
	return jsonResponse(http.StatusOK, payload)
}

func preferTeamPlan(flag *bool) string {
	if flag == nil || *flag {
		return "prefer_team"
	}
	return ""
}

func (a *App) handleReauth(req ManagementRequest) ManagementResponse {
	var body struct {
		AuthIndex  string `json:"auth_index"`
		Email      string `json:"email"`
		AllNeeded  bool   `json:"all_needed"`
		AllowNew   bool   `json:"allow_new"`
		PreferTeam *bool  `json:"prefer_team"`
	}
	if err := json.Unmarshal(req.Body, &body); err != nil {
		return jsonError(http.StatusBadRequest, "invalid_json", "请求体不是合法 JSON")
	}

	entries, err := a.listHostAuthFiles()
	if err != nil {
		return jsonError(http.StatusInternalServerError, "host_auth_error", err.Error())
	}

	now := time.Now().UTC()
	if body.AllNeeded {
		queued := make([]string, 0)
		skipped := make([]string, 0)
		for _, entry := range entries {
			if !IsCodexAuth(entry) {
				continue
			}
			health, _ := ClassifyCodexAuth(entry, now)
			if health != HealthNeedsReauth {
				continue
			}
			email := normalizeEmail(entry.Email)
			if _, ok := a.store.GetCredential(email); !ok {
				skipped = append(skipped, fmt.Sprintf("%s（未绑定凭据）", firstNonEmptyString(email, entry.Name)))
				continue
			}
			ok, reason := a.enqueueTask(queuedTask{
				Key:       taskKey(entry.AuthIndex, email),
				AuthIndex: entry.AuthIndex,
				Email:     email,
				FileName:  entry.Name,
				Trigger:   "manual",
			})
			if ok {
				queued = append(queued, email)
			} else if reason != "" {
				skipped = append(skipped, fmt.Sprintf("%s（%s）", email, reason))
			}
		}
		return jsonResponse(http.StatusOK, map[string]any{
			"ok":      true,
			"queued":  queued,
			"skipped": skipped,
		})
	}

	targetAuthIndex := strings.TrimSpace(body.AuthIndex)
	targetEmail := normalizeEmail(body.Email)
	var matched *HostAuthFileEntry
	for i := range entries {
		e := entries[i]
		if !IsCodexAuth(e) {
			continue
		}
		if targetAuthIndex != "" && e.AuthIndex == targetAuthIndex {
			matched = &e
			break
		}
		if targetAuthIndex == "" && targetEmail != "" && strings.EqualFold(e.Email, targetEmail) {
			matched = &e
			break
		}
	}
	if matched == nil {
		if body.AllowNew && targetEmail != "" {
			if _, ok := a.store.GetCredential(targetEmail); !ok {
				return jsonError(http.StatusBadRequest, "missing_credential", fmt.Sprintf("账号 %s 尚未录入重登凭据，请先在「凭据管理」中导入", targetEmail))
			}
			ok, reason := a.enqueueTask(queuedTask{
				Key:               taskKey("", targetEmail),
				Email:             targetEmail,
				Trigger:           "new",
				PreferredPlanType: preferTeamPlan(body.PreferTeam),
			})
			if !ok {
				return jsonError(http.StatusConflict, "already_running", reason)
			}
			return jsonResponse(http.StatusOK, map[string]any{
				"ok":    true,
				"email": targetEmail,
				"new":   true,
			})
		}
		return jsonError(http.StatusNotFound, "auth_not_found", "未在 CPA 中找到对应的 Codex 账号")
	}

	email := normalizeEmail(matched.Email)
	if email == "" {
		email = targetEmail
	}
	if _, ok := a.store.GetCredential(email); !ok {
		return jsonError(http.StatusBadRequest, "missing_credential", fmt.Sprintf("账号 %s 尚未录入重登凭据，请先在「凭据管理」中导入", email))
	}

	ok, reason := a.enqueueTask(queuedTask{
		Key:       taskKey(matched.AuthIndex, email),
		AuthIndex: matched.AuthIndex,
		Email:     email,
		FileName:  matched.Name,
		Trigger:   "manual",
	})
	if !ok {
		return jsonError(http.StatusConflict, "already_running", reason)
	}
	return jsonResponse(http.StatusOK, map[string]any{
		"ok":         true,
		"auth_index": matched.AuthIndex,
		"email":      email,
		"file_name":  matched.Name,
	})
}

func (a *App) handleReauthDirect(req ManagementRequest) ManagementResponse {
	var body struct {
		Line           string `json:"line"`
		SaveCredential bool   `json:"save_credential"`
		PreferTeam     *bool  `json:"prefer_team"`
	}
	if err := json.Unmarshal(req.Body, &body); err != nil {
		return jsonError(http.StatusBadRequest, "invalid_json", "请求体不是合法 JSON")
	}
	cred, err := ParseAccountLine(body.Line)
	if err != nil {
		return jsonError(http.StatusBadRequest, "invalid_account_line", err.Error())
	}
	if body.SaveCredential {
		if _, _, errSave := a.store.UpsertCredentials([]SavedCredential{cred}); errSave != nil {
			return jsonError(http.StatusInternalServerError, "save_failed", errSave.Error())
		}
	}

	authIndex := ""
	fileName := ""
	if entries, errList := a.listHostAuthFiles(); errList == nil {
		for _, e := range entries {
			if IsCodexAuth(e) && strings.EqualFold(e.Email, cred.Email) {
				authIndex = e.AuthIndex
				fileName = e.Name
				break
			}
		}
	}

	credCopy := cred
	ok, reason := a.enqueueTask(queuedTask{
		Key:               taskKey(authIndex, cred.Email),
		AuthIndex:         authIndex,
		Email:             cred.Email,
		FileName:          fileName,
		Trigger:           "direct",
		PreferredPlanType: preferTeamPlan(body.PreferTeam),
		DirectCred:        &credCopy,
	})
	if !ok {
		return jsonError(http.StatusConflict, "already_running", reason)
	}
	return jsonResponse(http.StatusOK, map[string]any{
		"ok":         true,
		"email":      cred.Email,
		"auth_index": authIndex,
		"file_name":  fileName,
		"new":        authIndex == "",
	})
}

func (a *App) handleListCredentials(_ ManagementRequest) ManagementResponse {
	return jsonResponse(http.StatusOK, map[string]any{
		"ok":          true,
		"credentials": a.store.ListCredentialSummaries(),
	})
}

func (a *App) handleImportCredentials(req ManagementRequest) ManagementResponse {
	var body struct {
		Text         string `json:"text"`
		LoginMissing bool   `json:"login_missing"`
		PreferTeam   *bool  `json:"prefer_team"`
	}
	if err := json.Unmarshal(req.Body, &body); err != nil {
		return jsonError(http.StatusBadRequest, "invalid_json", "请求体不是合法 JSON")
	}
	creds, parseErrs := ParseAccountLines(body.Text)
	if len(creds) == 0 {
		msg := "没有有效的账号行"
		if len(parseErrs) > 0 {
			msg = strings.Join(parseErrs, "；")
		}
		return jsonError(http.StatusBadRequest, "invalid_credentials", msg)
	}
	added, updated, err := a.store.UpsertCredentials(creds)
	if err != nil {
		return jsonError(http.StatusInternalServerError, "save_failed", err.Error())
	}

	queued := make([]string, 0)
	skipped := make([]string, 0)
	if body.LoginMissing {
		existingEmails := make(map[string]struct{})
		if entries, errList := a.listHostAuthFiles(); errList == nil {
			for _, e := range entries {
				if IsCodexAuth(e) {
					if em := normalizeEmail(e.Email); em != "" {
						existingEmails[em] = struct{}{}
					}
				}
			}
		}
		planPref := preferTeamPlan(body.PreferTeam)
		for _, cred := range creds {
			if _, exists := existingEmails[cred.Email]; exists {
				skipped = append(skipped, fmt.Sprintf("%s（已在 CPA 中）", cred.Email))
				continue
			}
			ok, reason := a.enqueueTask(queuedTask{
				Key:               taskKey("", cred.Email),
				Email:             cred.Email,
				Trigger:           "import",
				PreferredPlanType: planPref,
			})
			if ok {
				queued = append(queued, cred.Email)
			} else if reason != "" {
				skipped = append(skipped, fmt.Sprintf("%s（%s）", cred.Email, reason))
			}
		}
	}

	return jsonResponse(http.StatusOK, map[string]any{
		"ok":          true,
		"added":       added,
		"updated":     updated,
		"queued":      queued,
		"skipped":     skipped,
		"errors":      parseErrs,
		"credentials": a.store.ListCredentialSummaries(),
	})
}

func (a *App) handleDeleteCredential(req ManagementRequest) ManagementResponse {
	email := normalizeEmail(req.Query.Get("email"))
	if email == "" && len(req.Body) > 0 {
		var body struct {
			Email string `json:"email"`
		}
		if err := json.Unmarshal(req.Body, &body); err == nil {
			email = normalizeEmail(body.Email)
		}
	}
	if email == "" {
		return jsonError(http.StatusBadRequest, "missing_email", "请指定要删除的邮箱")
	}
	deleted, err := a.store.DeleteCredential(email)
	if err != nil {
		return jsonError(http.StatusInternalServerError, "delete_failed", err.Error())
	}
	return jsonResponse(http.StatusOK, map[string]any{
		"ok":          true,
		"deleted":     deleted,
		"credentials": a.store.ListCredentialSummaries(),
	})
}

func (a *App) handleUpdateSettings(req ManagementRequest) ManagementResponse {
	var patch RuntimeOverrides
	if err := json.Unmarshal(req.Body, &patch); err != nil {
		return jsonError(http.StatusBadRequest, "invalid_json", "设置内容不是合法 JSON")
	}
	if err := a.store.UpdateOverrides(patch); err != nil {
		return jsonError(http.StatusInternalServerError, "save_failed", err.Error())
	}
	cfg := a.effectiveConfig()
	if cfg.AutoReauth {
		a.triggerWatcherSoon()
	}
	return jsonResponse(http.StatusOK, map[string]any{
		"ok":       true,
		"settings": cfg,
	})
}

func (a *App) handleResetBackoff(req ManagementRequest) ManagementResponse {
	var body struct {
		Email string `json:"email"`
	}
	if len(req.Body) > 0 {
		_ = json.Unmarshal(req.Body, &body)
	}
	if err := a.store.ResetBackoff(body.Email); err != nil {
		return jsonError(http.StatusInternalServerError, "save_failed", err.Error())
	}
	return jsonResponse(http.StatusOK, map[string]any{"ok": true})
}

func (a *App) handleProbe(req ManagementRequest) ManagementResponse {
	var body struct {
		ProxyURL string `json:"proxy_url"`
	}
	if len(req.Body) > 0 {
		_ = json.Unmarshal(req.Body, &body)
	}
	cfg := a.effectiveConfig()
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	res := a.worker.Probe(ctx, cfg, body.ProxyURL)
	return jsonResponse(http.StatusOK, res)
}

func (a *App) handleClearLogs(_ ManagementRequest) ManagementResponse {
	if err := a.store.ClearHistory(); err != nil {
		return jsonError(http.StatusInternalServerError, "save_failed", err.Error())
	}
	return jsonResponse(http.StatusOK, map[string]any{"ok": true})
}

func jsonResponse(status int, payload any) ManagementResponse {
	body, _ := json.Marshal(payload)
	return ManagementResponse{
		StatusCode: status,
		Headers: http.Header{
			"Content-Type":  []string{"application/json; charset=utf-8"},
			"Cache-Control": []string{"no-store"},
		},
		Body: body,
	}
}

func jsonError(status int, code, message string) ManagementResponse {
	return jsonResponse(status, map[string]any{
		"ok":      false,
		"code":    code,
		"message": message,
	})
}
