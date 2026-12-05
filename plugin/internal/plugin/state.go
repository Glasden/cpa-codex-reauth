package plugin

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

const maxHistoryEntries = 100

var (
	emailRe      = regexp.MustCompile(`^[^\s@|]+@[^\s@|]+\.[^\s@|]+$`)
	fieldSplitRe = regexp.MustCompile(`\s*-{2,}\s*|\s*\|\s*`)
	totpBase32Re = regexp.MustCompile(`^[A-Z2-7]{8,128}$`)
	totpStripRe  = regexp.MustCompile(`[\s\-_=]`)
)

type SavedCredential struct {
	Email      string    `json:"email"`
	Password   string    `json:"password"`
	TOTPSecret string    `json:"totp_secret,omitempty"`
	Note       string    `json:"note,omitempty"`
	UpdatedAt  time.Time `json:"updated_at"`
}

// CredentialSummary is safe to return to the UI (never exposes password or TOTP secret).
type CredentialSummary struct {
	Email     string    `json:"email"`
	HasTOTP   bool      `json:"has_totp"`
	Note      string    `json:"note,omitempty"`
	UpdatedAt time.Time `json:"updated_at"`
}

type RuntimeOverrides struct {
	AutoReauth           *bool   `json:"auto_reauth,omitempty"`
	PollIntervalSeconds  *int    `json:"poll_interval_seconds,omitempty"`
	RetryCooldownMinutes *int    `json:"retry_cooldown_minutes,omitempty"`
	MaxAutoAttempts      *int    `json:"max_auto_attempts,omitempty"`
	MinIntervalSeconds   *int    `json:"min_interval_seconds,omitempty"`
	ProxyURL             *string `json:"proxy_url,omitempty"`
	WorkerURL            *string `json:"worker_url,omitempty"`
	Impersonates         *string `json:"impersonates,omitempty"`
}

type BackoffState struct {
	ConsecutiveFailures int       `json:"consecutive_failures"`
	LastAttemptAt       time.Time `json:"last_attempt_at,omitempty"`
	NextAutoRetryAt     time.Time `json:"next_auto_retry_at,omitempty"`
	LastError           string    `json:"last_error,omitempty"`
	LastErrorCode       string    `json:"last_error_code,omitempty"`
	AutoPaused          bool      `json:"auto_paused,omitempty"`
	LastSuccessAt       time.Time `json:"last_success_at,omitempty"`
}

type ReauthLog struct {
	ID        int64     `json:"id"`
	Time      time.Time `json:"time"`
	Email     string    `json:"email"`
	FileName  string    `json:"file_name,omitempty"`
	Trigger   string    `json:"trigger"` // manual | auto | direct
	Success   bool      `json:"success"`
	PlanType  string    `json:"plan_type,omitempty"`
	AccountID string    `json:"account_id,omitempty"`
	ElapsedMS int64     `json:"elapsed_ms,omitempty"`
	Message   string    `json:"message"`
	ErrorCode string    `json:"error_code,omitempty"`
}

type persistedState struct {
	Version     int                        `json:"version"`
	Credentials map[string]SavedCredential `json:"credentials"`
	Overrides   RuntimeOverrides           `json:"overrides"`
	Backoff     map[string]BackoffState    `json:"backoff"`
	History     []ReauthLog                `json:"history"`
	NextLogID   int64                      `json:"next_log_id"`
}

type StateStore struct {
	mu    sync.RWMutex
	path  string
	state persistedState
}

func NewStateStore() *StateStore {
	return &StateStore{
		state: emptyPersistedState(),
	}
}

func emptyPersistedState() persistedState {
	return persistedState{
		Version:     1,
		Credentials: make(map[string]SavedCredential),
		Backoff:     make(map[string]BackoffState),
		History:     make([]ReauthLog, 0),
		NextLogID:   1,
	}
}

func (s *StateStore) ConfigurePath(path string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	clean := strings.TrimSpace(path)
	if clean == "" {
		clean = DefaultStateFile
	}
	if s.path == clean {
		return nil
	}
	s.path = clean
	raw, err := os.ReadFile(clean)
	if err != nil {
		if os.IsNotExist(err) {
			s.state = emptyPersistedState()
			return nil
		}
		return fmt.Errorf("read state file %s: %w", clean, err)
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		s.state = emptyPersistedState()
		return nil
	}
	var loaded persistedState
	if err := json.Unmarshal(raw, &loaded); err != nil {
		return fmt.Errorf("parse state file %s: %w", clean, err)
	}
	if loaded.Credentials == nil {
		loaded.Credentials = make(map[string]SavedCredential)
	}
	if loaded.Backoff == nil {
		loaded.Backoff = make(map[string]BackoffState)
	}
	if loaded.History == nil {
		loaded.History = make([]ReauthLog, 0)
	}
	if loaded.NextLogID <= 0 {
		loaded.NextLogID = int64(len(loaded.History)) + 1
	}
	s.state = loaded
	return nil
}

func (s *StateStore) saveLocked() error {
	if s.path == "" {
		return nil
	}
	dir := filepath.Dir(s.path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("create state dir: %w", err)
		}
	}
	encoded, err := json.MarshalIndent(s.state, "", "  ")
	if err != nil {
		return fmt.Errorf("encode state: %w", err)
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, encoded, 0o600); err != nil {
		return fmt.Errorf("write temp state file: %w", err)
	}
	if err := os.Rename(tmp, s.path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("replace state file: %w", err)
	}
	return nil
}

func (s *StateStore) EffectiveConfig(base Config) Config {
	s.mu.RLock()
	ov := s.state.Overrides
	s.mu.RUnlock()

	out := base
	if ov.AutoReauth != nil {
		out.AutoReauth = *ov.AutoReauth
	}
	if ov.PollIntervalSeconds != nil {
		out.PollIntervalSeconds = *ov.PollIntervalSeconds
	}
	if ov.RetryCooldownMinutes != nil {
		out.RetryCooldownMinutes = *ov.RetryCooldownMinutes
	}
	if ov.MaxAutoAttempts != nil {
		out.MaxAutoAttempts = *ov.MaxAutoAttempts
	}
	if ov.MinIntervalSeconds != nil {
		out.MinIntervalSeconds = *ov.MinIntervalSeconds
	}
	if ov.ProxyURL != nil {
		out.ProxyURL = *ov.ProxyURL
	}
	if ov.WorkerURL != nil {
		out.WorkerURL = *ov.WorkerURL
	}
	if ov.Impersonates != nil {
		out.Impersonates = *ov.Impersonates
	}
	return out.Normalized()
}

func (s *StateStore) UpdateOverrides(patch RuntimeOverrides) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if patch.AutoReauth != nil {
		v := *patch.AutoReauth
		s.state.Overrides.AutoReauth = &v
	}
	if patch.PollIntervalSeconds != nil {
		v := *patch.PollIntervalSeconds
		if v < 15 {
			v = 15
		}
		s.state.Overrides.PollIntervalSeconds = &v
	}
	if patch.RetryCooldownMinutes != nil {
		v := *patch.RetryCooldownMinutes
		if v < 1 {
			v = 1
		}
		s.state.Overrides.RetryCooldownMinutes = &v
	}
	if patch.MaxAutoAttempts != nil {
		v := *patch.MaxAutoAttempts
		if v < 1 {
			v = 1
		}
		s.state.Overrides.MaxAutoAttempts = &v
	}
	if patch.MinIntervalSeconds != nil {
		v := *patch.MinIntervalSeconds
		if v < 0 {
			v = 0
		}
		s.state.Overrides.MinIntervalSeconds = &v
	}
	if patch.ProxyURL != nil {
		v := strings.TrimSpace(*patch.ProxyURL)
		s.state.Overrides.ProxyURL = &v
	}
	if patch.WorkerURL != nil {
		v := strings.TrimRight(strings.TrimSpace(*patch.WorkerURL), "/")
		s.state.Overrides.WorkerURL = &v
	}
	if patch.Impersonates != nil {
		v := strings.TrimSpace(*patch.Impersonates)
		s.state.Overrides.Impersonates = &v
	}
	return s.saveLocked()
}

func (s *StateStore) GetCredential(email string) (SavedCredential, bool) {
	key := normalizeEmail(email)
	if key == "" {
		return SavedCredential{}, false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	cred, ok := s.state.Credentials[key]
	return cred, ok
}

func (s *StateStore) ListCredentialSummaries() []CredentialSummary {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]CredentialSummary, 0, len(s.state.Credentials))
	for _, cred := range s.state.Credentials {
		out = append(out, CredentialSummary{
			Email:     cred.Email,
			HasTOTP:   strings.TrimSpace(cred.TOTPSecret) != "",
			Note:      cred.Note,
			UpdatedAt: cred.UpdatedAt,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Email < out[j].Email
	})
	return out
}

func (s *StateStore) UpsertCredentials(creds []SavedCredential) (int, int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	added, updated := 0, 0
	for _, cred := range creds {
		key := normalizeEmail(cred.Email)
		if key == "" {
			continue
		}
		cred.Email = key
		cred.UpdatedAt = now
		if _, exists := s.state.Credentials[key]; exists {
			updated++
		} else {
			added++
		}
		s.state.Credentials[key] = cred
		// Updating credentials clears any paused auto-reauth backoff for that account.
		if b, exists := s.state.Backoff[key]; exists {
			b.ConsecutiveFailures = 0
			b.NextAutoRetryAt = time.Time{}
			b.AutoPaused = false
			b.LastError = ""
			b.LastErrorCode = ""
			s.state.Backoff[key] = b
		}
	}
	if err := s.saveLocked(); err != nil {
		return 0, 0, err
	}
	return added, updated, nil
}

func (s *StateStore) DeleteCredential(email string) (bool, error) {
	key := normalizeEmail(email)
	if key == "" {
		return false, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.state.Credentials[key]; !exists {
		return false, nil
	}
	delete(s.state.Credentials, key)
	return true, s.saveLocked()
}

func (s *StateStore) GetBackoff(email string) BackoffState {
	key := normalizeEmail(email)
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.state.Backoff[key]
}

func (s *StateStore) RecordSuccess(email, fileName, trigger, planType, accountID, message string, elapsedMS int64) {
	key := normalizeEmail(email)
	now := time.Now().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	if key != "" {
		s.state.Backoff[key] = BackoffState{
			ConsecutiveFailures: 0,
			LastAttemptAt:       now,
			LastSuccessAt:       now,
			AutoPaused:          false,
		}
	}
	s.appendLogLocked(ReauthLog{
		Time:      now,
		Email:     key,
		FileName:  fileName,
		Trigger:   trigger,
		Success:   true,
		PlanType:  planType,
		AccountID: accountID,
		ElapsedMS: elapsedMS,
		Message:   message,
	})
	_ = s.saveLocked()
}

func (s *StateStore) RecordFailure(email, fileName, trigger, errMsg, errCode string, phoneRequired bool, elapsedMS int64, cooldownMinutes, maxAttempts int) {
	key := normalizeEmail(email)
	now := time.Now().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	if key != "" {
		b := s.state.Backoff[key]
		b.ConsecutiveFailures++
		b.LastAttemptAt = now
		b.LastError = errMsg
		b.LastErrorCode = errCode
		// Phone verification or bad password should immediately pause auto-retry until user intervenes.
		if phoneRequired || errCode == "invalid_username_or_password" || errCode == "mfa_totp_secret_required" || b.ConsecutiveFailures >= maxAttempts {
			b.AutoPaused = true
			b.NextAutoRetryAt = time.Time{}
		} else {
			if cooldownMinutes < 1 {
				cooldownMinutes = 1
			}
			b.NextAutoRetryAt = now.Add(time.Duration(cooldownMinutes) * time.Minute)
		}
		s.state.Backoff[key] = b
	}
	s.appendLogLocked(ReauthLog{
		Time:      now,
		Email:     key,
		FileName:  fileName,
		Trigger:   trigger,
		Success:   false,
		ElapsedMS: elapsedMS,
		Message:   errMsg,
		ErrorCode: errCode,
	})
	_ = s.saveLocked()
}

func (s *StateStore) ResetBackoff(email string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := normalizeEmail(email)
	if key == "" {
		s.state.Backoff = make(map[string]BackoffState)
	} else {
		if b, exists := s.state.Backoff[key]; exists {
			b.ConsecutiveFailures = 0
			b.NextAutoRetryAt = time.Time{}
			b.AutoPaused = false
			b.LastError = ""
			b.LastErrorCode = ""
			s.state.Backoff[key] = b
		}
	}
	return s.saveLocked()
}

func (s *StateStore) History() []ReauthLog {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]ReauthLog, len(s.state.History))
	copy(out, s.state.History)
	return out
}

func (s *StateStore) ClearHistory() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.state.History = make([]ReauthLog, 0)
	return s.saveLocked()
}

func (s *StateStore) appendLogLocked(entry ReauthLog) {
	entry.ID = s.state.NextLogID
	s.state.NextLogID++
	s.state.History = append([]ReauthLog{entry}, s.state.History...)
	if len(s.state.History) > maxHistoryEntries {
		s.state.History = s.state.History[:maxHistoryEntries]
	}
}

func normalizeEmail(email string) string {
	return strings.ToLower(strings.TrimSpace(email))
}

func NormalizeTOTPSecret(raw string) (string, error) {
	text := strings.TrimSpace(raw)
	if text == "" {
		return "", nil
	}
	low := strings.ToLower(text)
	if strings.HasPrefix(low, "otpauth://") || strings.HasPrefix(low, "otpauth:") {
		parsed, err := url.Parse(text)
		if err != nil {
			return "", fmt.Errorf("otpauth URI 解析失败")
		}
		text = strings.TrimSpace(parsed.Query().Get("secret"))
	}
	normalized := strings.ToUpper(totpStripRe.ReplaceAllString(text, ""))
	if !totpBase32Re.MatchString(normalized) {
		return "", fmt.Errorf("2FA 密钥不是有效的 Base32 格式")
	}
	return normalized, nil
}

// ParseAccountLine parses "email----password----2fa" (or "|" separator, otpauth://, optional 2FA).
func ParseAccountLine(raw string) (SavedCredential, error) {
	text := strings.TrimSpace(raw)
	if text == "" {
		return SavedCredential{}, fmt.Errorf("空行")
	}
	partsRaw := fieldSplitRe.Split(text, -1)
	parts := make([]string, 0, len(partsRaw))
	for _, p := range partsRaw {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			parts = append(parts, trimmed)
		}
	}
	if len(parts) < 2 {
		return SavedCredential{}, fmt.Errorf("格式应为 邮箱----密码----2fa（或无 2FA 的 邮箱----密码，支持 ---- 或 | 分隔）")
	}
	email := normalizeEmail(parts[0])
	if !emailRe.MatchString(email) {
		return SavedCredential{}, fmt.Errorf("邮箱格式不合法：%s", parts[0])
	}
	password := parts[1]
	if password == "" {
		return SavedCredential{}, fmt.Errorf("缺少密码")
	}
	var totpSecret string
	if len(parts) >= 3 && parts[2] != "" && parts[2] != "-" && strings.ToLower(parts[2]) != "none" {
		normalized, err := NormalizeTOTPSecret(parts[2])
		if err != nil {
			return SavedCredential{}, err
		}
		totpSecret = normalized
	}
	return SavedCredential{
		Email:      email,
		Password:   password,
		TOTPSecret: totpSecret,
	}, nil
}

func ParseAccountLines(raw string) ([]SavedCredential, []string) {
	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	seen := make(map[string]struct{})
	creds := make([]SavedCredential, 0)
	errs := make([]string, 0)
	lineNo := 0
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		lineNo++
		cred, err := ParseAccountLine(trimmed)
		if err != nil {
			errs = append(errs, fmt.Sprintf("第 %d 行：%v", lineNo, err))
			continue
		}
		if _, dup := seen[cred.Email]; dup {
			errs = append(errs, fmt.Sprintf("第 %d 行：重复邮箱 %s，已跳过", lineNo, cred.Email))
			continue
		}
		seen[cred.Email] = struct{}{}
		creds = append(creds, cred)
	}
	return creds, errs
}
