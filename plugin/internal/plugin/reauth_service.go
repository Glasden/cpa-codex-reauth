package plugin

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"time"
)

var unsafeFilenameRe = regexp.MustCompile(`[^\w.@+-]+`)

type ActiveJob struct {
	Key       string       `json:"key"`
	AuthIndex string       `json:"auth_index,omitempty"`
	Email     string       `json:"email"`
	FileName  string       `json:"file_name,omitempty"`
	Trigger   string       `json:"trigger"`
	Status    string       `json:"status"` // queued | running
	Step      string       `json:"step"`
	StepLabel string       `json:"step_label"`
	Steps     []WorkerStep `json:"steps,omitempty"`
	StartedAt time.Time    `json:"started_at"`
}

type queuedTask struct {
	Key               string
	AuthIndex         string
	Email             string
	FileName          string
	Trigger           string // manual | auto | direct | import | new
	PreferredPlanType string
	DirectCred        *SavedCredential
}

func (a *App) startBackgroundLoops() {
	a.loopMu.Lock()
	defer a.loopMu.Unlock()
	if a.loopStarted {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	a.loopCancel = cancel
	a.loopStarted = true

	a.loopWG.Add(2)
	go func() {
		defer a.loopWG.Done()
		a.runTaskWorker(ctx)
	}()
	go func() {
		defer a.loopWG.Done()
		a.runAutoWatcher(ctx)
	}()
}

func (a *App) stopBackgroundLoops() {
	a.loopMu.Lock()
	cancel := a.loopCancel
	started := a.loopStarted
	a.loopStarted = false
	a.loopCancel = nil
	a.loopMu.Unlock()
	if started && cancel != nil {
		cancel()
		a.loopWG.Wait()
	}
}

func (a *App) triggerWatcherSoon() {
	select {
	case a.watchWake <- struct{}{}:
	default:
	}
}

func (a *App) runAutoWatcher(ctx context.Context) {
	// Wait briefly after startup so CPA finishes loading auth files before first scan.
	startupTimer := time.NewTimer(8 * time.Second)
	defer startupTimer.Stop()
	select {
	case <-ctx.Done():
		return
	case <-startupTimer.C:
	}

	for {
		cfg := a.effectiveConfig()
		if cfg.Enabled && cfg.AutoReauth {
			a.scanAndEnqueueAuto()
		}
		interval := time.Duration(cfg.PollIntervalSeconds) * time.Second
		if interval < 15*time.Second {
			interval = 15 * time.Second
		}
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-a.watchWake:
			timer.Stop()
			// Debounce rapid burst failures before scanning.
			debounce := time.NewTimer(2 * time.Second)
			select {
			case <-ctx.Done():
				debounce.Stop()
				return
			case <-debounce.C:
			}
		case <-timer.C:
		}
	}
}

func (a *App) scanAndEnqueueAuto() {
	entries, err := a.listHostAuthFiles()
	if err != nil {
		return
	}
	now := time.Now().UTC()
	cfg := a.effectiveConfig()
	for _, entry := range entries {
		if !IsCodexAuth(entry) {
			continue
		}
		health, _ := ClassifyCodexAuth(entry, now)
		if health != HealthNeedsReauth {
			continue
		}
		email := normalizeEmail(entry.Email)
		if email == "" {
			continue
		}
		if _, ok := a.store.GetCredential(email); !ok {
			continue
		}
		backoff := a.store.GetBackoff(email)
		if backoff.AutoPaused {
			continue
		}
		if !backoff.NextAutoRetryAt.IsZero() && now.Before(backoff.NextAutoRetryAt) {
			continue
		}
		if backoff.ConsecutiveFailures >= cfg.MaxAutoAttempts {
			continue
		}
		_, _ = a.enqueueTask(queuedTask{
			Key:       taskKey(entry.AuthIndex, email),
			AuthIndex: entry.AuthIndex,
			Email:     email,
			FileName:  entry.Name,
			Trigger:   "auto",
		})
	}
}

func taskKey(authIndex, email string) string {
	if idx := strings.TrimSpace(authIndex); idx != "" {
		return "auth:" + idx
	}
	return "email:" + normalizeEmail(email)
}

func (a *App) enqueueTask(task queuedTask) (bool, string) {
	if task.Key == "" {
		task.Key = taskKey(task.AuthIndex, task.Email)
	}
	a.jobsMu.Lock()
	if _, exists := a.activeJobs[task.Key]; exists {
		a.jobsMu.Unlock()
		return false, "该账号已在重登队列中"
	}
	// Also prevent two concurrent jobs for the exact same email.
	for _, existing := range a.activeJobs {
		if existing.Email != "" && existing.Email == task.Email {
			a.jobsMu.Unlock()
			return false, "该邮箱正在重登中"
		}
	}
	a.activeJobs[task.Key] = &ActiveJob{
		Key:       task.Key,
		AuthIndex: task.AuthIndex,
		Email:     task.Email,
		FileName:  task.FileName,
		Trigger:   task.Trigger,
		Status:    "queued",
		Step:      "queued",
		StepLabel: "排队等待中",
		StartedAt: time.Now().UTC(),
	}
	a.jobsMu.Unlock()

	select {
	case a.taskQueue <- task:
		return true, ""
	default:
		a.jobsMu.Lock()
		delete(a.activeJobs, task.Key)
		a.jobsMu.Unlock()
		return false, "重登任务队列已满，请稍后再试"
	}
}

func (a *App) activeJobsSnapshot() []ActiveJob {
	a.jobsMu.Lock()
	defer a.jobsMu.Unlock()
	out := make([]ActiveJob, 0, len(a.activeJobs))
	for _, job := range a.activeJobs {
		cp := *job
		if len(job.Steps) > 0 {
			cp.Steps = append([]WorkerStep(nil), job.Steps...)
		}
		out = append(out, cp)
	}
	return out
}

func (a *App) updateActiveJob(key string, fn func(*ActiveJob)) {
	a.jobsMu.Lock()
	defer a.jobsMu.Unlock()
	if job, ok := a.activeJobs[key]; ok {
		fn(job)
	}
}

func (a *App) finishActiveJob(key string) {
	a.jobsMu.Lock()
	defer a.jobsMu.Unlock()
	delete(a.activeJobs, key)
}

func (a *App) runTaskWorker(ctx context.Context) {
	var lastRun time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case task := <-a.taskQueue:
			cfg := a.effectiveConfig()
			if !lastRun.IsZero() && cfg.MinIntervalSeconds > 0 {
				wait := time.Duration(cfg.MinIntervalSeconds)*time.Second - time.Since(lastRun)
				if wait > 0 {
					a.updateActiveJob(task.Key, func(j *ActiveJob) {
						j.Status = "running"
						j.Step = "pacing"
						j.StepLabel = fmt.Sprintf("间隔限速等待 %.0fs", wait.Seconds())
					})
					t := time.NewTimer(wait)
					select {
					case <-ctx.Done():
						t.Stop()
						a.finishActiveJob(task.Key)
						return
					case <-t.C:
					}
				}
			}
			a.executeTask(ctx, task)
			lastRun = time.Now()
		}
	}
}

func (a *App) executeTask(ctx context.Context, task queuedTask) {
	defer a.finishActiveJob(task.Key)
	started := time.Now()
	cfg := a.effectiveConfig()

	a.updateActiveJob(task.Key, func(j *ActiveJob) {
		j.Status = "running"
		j.Step = "prepare"
		j.StepLabel = "读取现有凭据与配置"
	})

	var cred SavedCredential
	if task.DirectCred != nil {
		cred = *task.DirectCred
	} else {
		var ok bool
		cred, ok = a.store.GetCredential(task.Email)
		if !ok {
			a.store.RecordFailure(task.Email, task.FileName, task.Trigger, "未找到该邮箱的登录凭据", "missing_credential", false, time.Since(started).Milliseconds(), cfg.RetryCooldownMinutes, cfg.MaxAutoAttempts)
			return
		}
	}

	var existingJSON map[string]any
	targetFileName := strings.TrimSpace(task.FileName)
	preferredAccountID := ""
	preferredPlanType := strings.TrimSpace(task.PreferredPlanType)

	if strings.TrimSpace(task.AuthIndex) != "" {
		name, data, err := a.getHostAuthFile(task.AuthIndex)
		if err == nil {
			if name != "" {
				targetFileName = name
			}
			existingJSON = data
			preferredAccountID = firstNonEmptyString(data["account_id"], data["chatgpt_account_id"])
			if existingPlan := firstNonEmptyString(data["plan_type"], data["chatgpt_plan_type"]); existingPlan != "" {
				preferredPlanType = existingPlan
			}
		}
	}

	if targetFileName == "" {
		targetFileName = safeAuthFilename(cred.Email)
	}

	jobCtx, cancel := context.WithTimeout(ctx, 210*time.Second)
	defer cancel()

	workerJobID, err := a.worker.StartJob(jobCtx, cfg, WorkerReauthPayload{
		Email:              cred.Email,
		Password:           cred.Password,
		TOTPSecret:         cred.TOTPSecret,
		Proxy:              cfg.ProxyURL,
		Impersonates:       cfg.Impersonates,
		TOTPPeriod:         30,
		PreferredAccountID: preferredAccountID,
		PreferredPlanType:  preferredPlanType,
	})
	if err != nil {
		msg := "调用重登 Worker 失败：" + err.Error()
		a.store.RecordFailure(cred.Email, targetFileName, task.Trigger, msg, "worker_error", false, time.Since(started).Milliseconds(), cfg.RetryCooldownMinutes, cfg.MaxAutoAttempts)
		a.emitHostLog("warn", msg, map[string]any{"email": cred.Email, "trigger": task.Trigger})
		return
	}

	var finalSnap WorkerJobSnapshot
	ticker := time.NewTicker(800 * time.Millisecond)
	defer ticker.Stop()

pollLoop:
	for {
		snap, errPoll := a.worker.GetJob(jobCtx, cfg, workerJobID, false)
		if errPoll != nil {
			msg := "轮询重登任务失败：" + errPoll.Error()
			a.store.RecordFailure(cred.Email, targetFileName, task.Trigger, msg, "worker_poll_error", false, time.Since(started).Milliseconds(), cfg.RetryCooldownMinutes, cfg.MaxAutoAttempts)
			a.emitHostLog("warn", msg, map[string]any{"email": cred.Email, "trigger": task.Trigger})
			return
		}
		a.updateActiveJob(task.Key, func(j *ActiveJob) {
			j.Step = snap.Step
			j.StepLabel = snap.StepLabel
			j.Steps = snap.Steps
		})
		if snap.Status == "done" || snap.Status == "error" {
			// Consume once finished so the worker immediately drops raw tokens from RAM.
			if consumed, errConsume := a.worker.GetJob(jobCtx, cfg, workerJobID, true); errConsume == nil {
				finalSnap = consumed
			} else {
				finalSnap = snap
			}
			break pollLoop
		}
		select {
		case <-jobCtx.Done():
			msg := "重登超时或被取消"
			a.store.RecordFailure(cred.Email, targetFileName, task.Trigger, msg, "timeout", false, time.Since(started).Milliseconds(), cfg.RetryCooldownMinutes, cfg.MaxAutoAttempts)
			a.emitHostLog("warn", msg, map[string]any{"email": cred.Email, "trigger": task.Trigger})
			return
		case <-ticker.C:
		}
	}

	elapsedMS := time.Since(started).Milliseconds()
	if finalSnap.Status != "done" || !finalSnap.OK {
		errMsg := strings.TrimSpace(finalSnap.Error)
		if errMsg == "" {
			errMsg = "协议重登失败"
		}
		errCode := strings.TrimSpace(finalSnap.ErrorCode)
		if errCode == "" {
			errCode = "reauth_failed"
		}
		a.store.RecordFailure(cred.Email, targetFileName, task.Trigger, errMsg, errCode, finalSnap.PhoneRequired, elapsedMS, cfg.RetryCooldownMinutes, cfg.MaxAutoAttempts)
		a.emitHostLog("warn", fmt.Sprintf("重登失败 (%s): %s", cred.Email, errMsg), map[string]any{"email": cred.Email, "trigger": task.Trigger, "error_code": errCode})
		return
	}

	a.updateActiveJob(task.Key, func(j *ActiveJob) {
		j.Step = "save"
		j.StepLabel = "写回 CPA 凭据并重置冷却"
	})

	merged, errMerge := MergeCodexAuthJSON(existingJSON, finalSnap.CPA, cred.Email)
	if errMerge != nil {
		msg := "合并 CPA 凭据失败：" + errMerge.Error()
		a.store.RecordFailure(cred.Email, targetFileName, task.Trigger, msg, "merge_failed", false, elapsedMS, cfg.RetryCooldownMinutes, cfg.MaxAutoAttempts)
		return
	}

	if _, errSave := a.saveHostAuthFile(targetFileName, merged); errSave != nil {
		msg := "保存凭据到 CPA 失败：" + errSave.Error()
		a.store.RecordFailure(cred.Email, targetFileName, task.Trigger, msg, "host_save_failed", false, elapsedMS, cfg.RetryCooldownMinutes, cfg.MaxAutoAttempts)
		a.emitHostLog("error", msg, map[string]any{"email": cred.Email, "file": targetFileName})
		return
	}

	// Best-effort clear any lingering cooldown/ModelStates for this auth record.
	if idx := a.resolveAuthIndexAfterSave(task.AuthIndex, targetFileName, cred.Email); idx != "" {
		_ = a.resetHostCooldown(idx)
	}

	newAccountID := firstNonEmptyString(merged["account_id"], finalSnap.AccountID)
	planType := firstNonEmptyString(merged["plan_type"], finalSnap.PlanType)
	msg := fmt.Sprintf("重登成功并已热加载到 CPA（%s）", targetFileName)
	if preferredAccountID != "" && newAccountID != "" && !strings.EqualFold(preferredAccountID, newAccountID) {
		msg += fmt.Sprintf("；注意 workspace ID 由 %s 变更为 %s", preferredAccountID, newAccountID)
	}
	a.store.RecordSuccess(cred.Email, targetFileName, task.Trigger, planType, newAccountID, msg, elapsedMS)
	a.emitHostLog("info", msg, map[string]any{
		"email":      cred.Email,
		"file":       targetFileName,
		"plan_type":  planType,
		"trigger":    task.Trigger,
		"elapsed_ms": elapsedMS,
	})
}

func (a *App) resolveAuthIndexAfterSave(origIndex, fileName, email string) string {
	if origIndex != "" {
		return origIndex
	}
	entries, err := a.listHostAuthFiles()
	if err != nil {
		return ""
	}
	for _, e := range entries {
		if !IsCodexAuth(e) {
			continue
		}
		if strings.EqualFold(e.Name, fileName) || (email != "" && strings.EqualFold(e.Email, email)) {
			return e.AuthIndex
		}
	}
	return ""
}

// MergeCodexAuthJSON merges freshly issued OAuth tokens into an existing CPA auth JSON
// while preserving user-managed fields (priority, weight, note, proxy_url, prefix, etc.).
func MergeCodexAuthJSON(existing map[string]any, fresh map[string]any, fallbackEmail string) (map[string]any, error) {
	accessToken := firstNonEmptyString(fresh["access_token"])
	refreshToken := firstNonEmptyString(fresh["refresh_token"])
	if accessToken == "" || refreshToken == "" {
		return nil, fmt.Errorf("fresh payload missing access_token or refresh_token")
	}

	merged := make(map[string]any, len(existing)+len(fresh)+2)
	for k, v := range existing {
		merged[k] = v
	}

	merged["type"] = "codex"
	merged["disabled"] = false
	merged["access_token"] = accessToken
	merged["refresh_token"] = refreshToken

	for _, key := range []string{
		"id_token",
		"account_id",
		"chatgpt_account_id",
		"plan_type",
		"chatgpt_plan_type",
		"email",
		"name",
		"last_refresh",
		"expired",
		"session_token",
	} {
		if val := firstNonEmptyString(fresh[key]); val != "" {
			merged[key] = val
		}
	}

	if firstNonEmptyString(merged["email"]) == "" && fallbackEmail != "" {
		merged["email"] = normalizeEmail(fallbackEmail)
	}
	if firstNonEmptyString(merged["last_refresh"]) == "" {
		merged["last_refresh"] = time.Now().UTC().Format(time.RFC3339)
	}
	return merged, nil
}

func firstNonEmptyString(values ...any) string {
	for _, v := range values {
		if s, ok := v.(string); ok {
			if trimmed := strings.TrimSpace(s); trimmed != "" {
				return trimmed
			}
		}
	}
	return ""
}

func safeAuthFilename(email string) string {
	cleaned := unsafeFilenameRe.ReplaceAllString(normalizeEmail(email), "_")
	cleaned = strings.Trim(cleaned, "._-")
	if cleaned == "" {
		cleaned = "codex-account"
	}
	return cleaned + "----cpa.json"
}
