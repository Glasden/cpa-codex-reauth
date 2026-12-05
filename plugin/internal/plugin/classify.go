package plugin

import (
	"strings"
	"time"
)

type HealthState string

const (
	HealthActive      HealthState = "active"
	HealthNeedsReauth HealthState = "needs_reauth"
	HealthCooling     HealthState = "cooling"
	HealthDisabled    HealthState = "disabled"
	HealthDeactivated HealthState = "deactivated"
)

var deactivatedTokens = []string{
	"account_deactivated",
	"account_suspended",
	"account_banned",
	"user_deactivated",
	"deactivated_workspace",
}

var transientTokens = []string{
	"server_is_overloaded",
	"rate_limit_exceeded",
	"insufficient_quota",
	"usage_limit_reached",
	"too many requests",
	"status 429",
	"status 502",
	"status 503",
	"status 504",
}

var reauthTokens = []string{
	"refresh_token_invalidated",
	"refresh_token_reused",
	"refresh_token_expired",
	"token_revoked",
	"invalid_grant",
	"invalid_client",
	"auth_unavailable",
	"invalidated oauth token",
	"token refresh failed",
	"401 unauthorized",
	"status 401",
	"request failed (401)",
	"unauthorized",
	"reauth",
	"re-login",
	"需重登",
	"重新登录",
}

var invalidGrantDisableTokens = []string{
	"invalid_grant",
	"refresh_token_invalidated",
	"refresh_token_reused",
	"refresh_token_expired",
	"token_revoked",
	"auth_unavailable",
	"invalidated oauth token",
}

func IsCodexAuth(entry HostAuthFileEntry) bool {
	if entry.RuntimeOnly {
		return false
	}
	provider := strings.ToLower(strings.TrimSpace(entry.Provider))
	typ := strings.ToLower(strings.TrimSpace(entry.Type))
	return provider == "codex" || typ == "codex"
}

func containsAny(haystack string, needles []string) bool {
	for _, needle := range needles {
		if strings.Contains(haystack, needle) {
			return true
		}
	}
	return false
}

// ClassifyCodexAuth maps a CPA runtime auth entry to an actionable health state.
func ClassifyCodexAuth(entry HostAuthFileEntry, now time.Time) (HealthState, string) {
	status := strings.ToLower(strings.TrimSpace(entry.Status))
	msg := strings.TrimSpace(entry.StatusMessage)
	msgLow := strings.ToLower(msg)

	if msgLow != "" && containsAny(msgLow, deactivatedTokens) {
		return HealthDeactivated, msg
	}

	// CPA disables an auth entry when it hits an unrecoverable invalid_grant refresh failure.
	if entry.Disabled || status == "disabled" {
		if msgLow != "" && containsAny(msgLow, invalidGrantDisableTokens) {
			return HealthNeedsReauth, msg
		}
		return HealthDisabled, msg
	}

	// Explicit reauth message always wins over generic cooling unless it is purely transient.
	if msgLow != "" && containsAny(msgLow, reauthTokens) && !containsAny(msgLow, transientTokens) {
		return HealthNeedsReauth, msg
	}

	// Terminal unauthorized error in CPA sets status=error, unavailable=true, NextRetryAfter=zero.
	if entry.Unavailable && status == "error" && entry.NextRetryAfter.IsZero() {
		if msgLow == "" || !containsAny(msgLow, transientTokens) {
			if msg == "" {
				return HealthNeedsReauth, "账号不可用且状态为 error"
			}
			return HealthNeedsReauth, msg
		}
	}

	if entry.Unavailable || (!entry.NextRetryAfter.IsZero() && now.Before(entry.NextRetryAfter)) {
		return HealthCooling, msg
	}

	if status == "error" {
		if msgLow != "" && containsAny(msgLow, transientTokens) {
			return HealthCooling, msg
		}
		return HealthNeedsReauth, msg
	}

	return HealthActive, msg
}

// IsReauthUsageFailure reports whether a UsageRecord represents a Codex 401/invalid-token failure.
func IsReauthUsageFailure(rec UsageRecord) bool {
	if !rec.Failed {
		return false
	}
	if strings.ToLower(strings.TrimSpace(rec.Provider)) != "codex" {
		return false
	}
	bodyLow := strings.ToLower(strings.TrimSpace(rec.Failure.Body))
	if containsAny(bodyLow, deactivatedTokens) {
		return false
	}
	if rec.Failure.StatusCode == 401 {
		return true
	}
	return containsAny(bodyLow, invalidGrantDisableTokens)
}
