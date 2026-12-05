"""Codex OAuth reauth runner wrapping boji1334/reauth-web's vendor protocol library."""

from __future__ import annotations

import random
import re
import secrets
import time
from dataclasses import dataclass, field
from typing import Callable
from urllib.parse import urlencode

from formats import session_to_payloads
from totp import TotpMfaClient
from vendor.lib.chatgpt_client import ChatGPTClient
from vendor.lib.http_client import create_http_session
from vendor.lib.oauth_client import (
    OAUTH_CLIENT_ID,
    OAUTH_ISSUER,
    OAUTH_REDIRECT_URI,
    OAuthClient,
)
from vendor.lib.utils import generate_pkce

OAUTH_SCOPE = "openid profile email offline_access"
DEFAULT_IMPERSONATES = "chrome124,chrome133a,chrome136,chrome120"

PHONE_FAILURES = {
    "add_phone",
    "add-phone",
    "phone_required",
    "add_phone_failed",
    "add_phone_requires_sms_client",
    "phone_verification",
    "phone_verification_required",
    "phone_number_required",
}

PHONE_MESSAGE = "该账号被要求手机号验证，协议重登无法自动通过"

ERROR_HINTS = {
    "phone_required": PHONE_MESSAGE,
    "add_phone_failed": PHONE_MESSAGE,
    "add_phone_requires_sms_client": PHONE_MESSAGE,
    "mfa_totp_secret_required": "该账号需要 2FA 密钥，请检查是否已填写正确的 TOTP Base32 密钥",
    "mfa_totp_factor_not_available": "该账号没有可用的 TOTP 验证器，无法自动通过 2FA",
    "mfa_totp_code_unavailable": "2FA 动态码校验未通过，可稍后重试",
    "mfa_primary_factor_required": "该账号要求主验证方式（非 TOTP）确认，无法自动通过",
    "email_otp_rejected_429": "邮箱验证码被限流，请稍后重试",
    "email_otp_not_found": "该账号触发了邮箱验证码校验，当前未配置自动收信",
    "invalid_username_or_password": "邮箱或密码不正确，请核对凭据",
    "rate_limit_exceeded": "登录被 OpenAI 限流，请等待几分钟后再试",
}


class ReauthError(RuntimeError):
    """Structured error raised when reauth fails."""

    def __init__(self, message: str, *, code: str = "reauth_failed", phone_required: bool = False):
        super().__init__(message)
        self.code = code
        self.phone_required = phone_required


@dataclass
class ReauthRequest:
    email: str
    password: str
    totp_secret: str = ""
    proxy: str = ""
    impersonates: str = DEFAULT_IMPERSONATES
    totp_period: int = 30
    preferred_account_id: str = ""
    preferred_plan_type: str = ""


def is_phone_required(reason: object) -> bool:
    text = str(reason or "").lower()
    return any(code in text for code in PHONE_FAILURES) or (
        "phone" in text and "sms" in text
    )


def build_authorize_url(code_challenge: str, state: str) -> str:
    params = {
        "response_type": "code",
        "client_id": OAUTH_CLIENT_ID,
        "redirect_uri": OAUTH_REDIRECT_URI,
        "scope": OAUTH_SCOPE,
        "code_challenge": code_challenge,
        "code_challenge_method": "S256",
        "state": state,
    }
    return f"{OAUTH_ISSUER}/oauth/authorize?{urlencode(params)}"


def select_preferred_workspace(
    workspaces: list,
    *,
    preferred_account_id: str = "",
    preferred_plan_type: str = "",
) -> str:
    """Pick the best workspace ID from OpenAI's auth session cookie.

    Priority:
      1. Exact match with the existing CPA auth file's account_id (so team accounts stay on the exact same workspace).
      2. Plan/kind match when preferred_plan_type is team/enterprise/business.
      3. First non-deactivated workspace with an ID.
    """
    candidates: list[dict] = [item for item in (workspaces or []) if isinstance(item, dict) and item.get("id")]
    if not candidates:
        return ""

    target_id = str(preferred_account_id or "").strip().lower()
    if target_id:
        for item in candidates:
            wid = str(item.get("id") or "").strip()
            if wid.lower() == target_id:
                return wid

    target_plan = str(preferred_plan_type or "").strip().lower()
    if target_plan in {"prefer_team", "team", "business", "enterprise"}:
        active = [
            item
            for item in candidates
            if not item.get("is_deactivated") and not item.get("deactivated")
        ]
        for item in active:
            markers = " ".join(
                str(item.get(k) or "").strip().lower()
                for k in ("kind", "structure", "plan_type", "type")
            )
            if any(tok in markers for tok in ("team", "organization", "org", "business", "enterprise", "workspace")) and "personal" not in markers:
                return str(item.get("id") or "").strip()
        if len(active) > 1:
            for item in active:
                if item.get("is_personal") is True:
                    continue
                markers = " ".join(
                    str(item.get(k) or "").strip().lower()
                    for k in ("kind", "structure", "plan_type", "type", "title", "name")
                )
                if "personal" not in markers and markers.strip():
                    return str(item.get("id") or "").strip()

    for item in candidates:
        if not item.get("is_deactivated") and not item.get("deactivated"):
            return str(item.get("id") or "").strip()

    return str(candidates[0].get("id") or "").strip()


class PinnedOAuthClient(OAuthClient):
    """OAuthClient subclass that preserves target workspace_id and reports progress."""

    def __init__(
        self,
        config: dict,
        *,
        proxy: str = "",
        preferred_account_id: str = "",
        preferred_plan_type: str = "",
        on_step: Callable[[str, str], None] | None = None,
    ):
        super().__init__(config, proxy=proxy, verbose=False)
        self.preferred_account_id = str(preferred_account_id or "").strip()
        self.preferred_plan_type = str(preferred_plan_type or "").strip()
        self._on_step = on_step
        self._emitted_steps: set[str] = set()

    def _emit_once(self, step: str, message: str) -> None:
        if self._on_step is not None and step not in self._emitted_steps:
            self._emitted_steps.add(step)
            self._on_step(step, message)

    def _log(self, msg):  # type: ignore[override]
        text = str(msg or "").lower()
        if "mfa" in text or "totp" in text:
            self._emit_once("mfa", "正在校验 2FA 动态码")
        elif "workspace" in text or "consent" in text:
            self._emit_once("workspace", "正在确认工作区与授权")
        super()._log(msg)

    def _decode_oauth_session_cookie(self):  # type: ignore[override]
        data = super()._decode_oauth_session_cookie()
        if not isinstance(data, dict):
            return data
        workspaces = data.get("workspaces")
        if isinstance(workspaces, list) and len(workspaces) > 1:
            preferred = select_preferred_workspace(
                workspaces,
                preferred_account_id=self.preferred_account_id,
                preferred_plan_type=self.preferred_plan_type,
            )
            if preferred:
                reordered = [
                    item
                    for item in workspaces
                    if isinstance(item, dict) and str(item.get("id") or "").strip().lower() == preferred.lower()
                ] + [
                    item
                    for item in workspaces
                    if not (isinstance(item, dict) and str(item.get("id") or "").strip().lower() == preferred.lower())
                ]
                data = dict(data)
                data["workspaces"] = reordered
        return data

    def _extract_workspace_id_from_session(self):  # type: ignore[override]
        data = self._decode_oauth_session_cookie()
        if not isinstance(data, dict):
            return ""
        workspaces = data.get("workspaces")
        if isinstance(workspaces, list) and workspaces:
            selected = select_preferred_workspace(
                workspaces,
                preferred_account_id=self.preferred_account_id,
                preferred_plan_type=self.preferred_plan_type,
            )
            if selected:
                return selected
        return super()._extract_workspace_id_from_session()

    def _extract_workspace_id_from_html(self, html_text):  # type: ignore[override]
        if self.preferred_account_id:
            text = (html_text or "").replace('\\"', '"')
            if re.search(re.escape(self.preferred_account_id), text, flags=re.IGNORECASE):
                return self.preferred_account_id
        return super()._extract_workspace_id_from_html(html_text)


def _failure_info(result: dict) -> tuple[str, str, bool]:
    detail = str(result.get("error") or "").strip()
    page = str(result.get("page_type") or "").strip()
    protocol = result.get("oauth_protocol") or {}
    last_page = str(protocol.get("last_page_type") or "").strip()
    status = protocol.get("last_status") or result.get("status") or ""
    phone = (
        is_phone_required(detail)
        or is_phone_required(page)
        or is_phone_required(last_page)
    )
    if phone:
        return PHONE_MESSAGE, detail or "phone_required", True
    hint = ERROR_HINTS.get(detail)
    if hint:
        return hint, detail, False
    parts = [item for item in (detail, page or last_page) if item]
    if status:
        parts.append(f"HTTP {status}")
    return " / ".join(parts) or "授权未完成", detail or "authorize_failed", False


def _impersonate_pool(raw: str) -> list[str]:
    values = [item.strip() for item in str(raw or "").split(",") if item.strip()]
    return values or ["chrome133a"]


def run_reauth(
    req: ReauthRequest,
    *,
    on_step: Callable[[str, str], None] | None = None,
) -> dict:
    """Execute one full OpenAI Codex OAuth protocol reauth and return CPA payload."""
    def emit(step: str, message: str) -> None:
        if on_step is not None:
            on_step(step, message)

    email = str(req.email or "").strip().lower()
    password = str(req.password or "")
    totp_secret = str(req.totp_secret or "").strip()
    if not email or not password:
        raise ReauthError("缺少邮箱或密码", code="invalid_credentials")

    pool = _impersonate_pool(req.impersonates)
    impersonate = random.choice(pool)
    proxy = str(req.proxy or "").strip()

    emit("session", f"建立干净会话 ({impersonate})")
    chatgpt_client = ChatGPTClient(
        proxy=proxy,
        verbose=False,
        impersonate=impersonate,
    )
    chatgpt_client.current_email = email
    oauth_cfg = {
        "oauth_phone_strategy": "sms",
        "sub2api_oauth_max_hops": 20,
        "oauth_email_otp_max_attempts": 3,
        "oauth_email_otp_timeout": 150,
        "sub2api_oauth_impersonates": ",".join(pool),
        "sub2api_redirect_uri": OAUTH_REDIRECT_URI,
    }
    oauth_client = PinnedOAuthClient(
        oauth_cfg,
        proxy=proxy,
        preferred_account_id=req.preferred_account_id,
        preferred_plan_type=req.preferred_plan_type,
        on_step=on_step,
    )
    oauth_client.session = chatgpt_client.session

    code_verifier, code_challenge = generate_pkce()
    state = secrets.token_urlsafe(32)
    authorize_url = build_authorize_url(code_challenge, state)
    mfa_client = (
        TotpMfaClient(totp_secret, period=max(10, int(req.totp_period or 30)))
        if totp_secret
        else None
    )

    started = time.monotonic()
    emit("login", "提交邮箱与密码，跟随 OpenAI 登录流程")
    try:
        try:
            result = oauth_client.authorize_external_oauth_url(
                authorize_url,
                chatgpt_client,
                expected_state=state,
                user_agent=getattr(chatgpt_client, "ua", "") or None,
                impersonate=getattr(chatgpt_client, "impersonate", "") or None,
                email=email,
                password=password,
                mfa_client=mfa_client,
            )
        except Exception as exc:  # noqa: BLE001
            if is_phone_required(exc):
                raise ReauthError(PHONE_MESSAGE, code="phone_required", phone_required=True) from exc
            raise ReauthError(f"登录流程异常：{type(exc).__name__}: {exc}", code="login_exception") from exc

        if not isinstance(result, dict) or not result.get("ok"):
            reason, code, phone = _failure_info(result if isinstance(result, dict) else {})
            raise ReauthError(f"授权失败：{reason}", code=code, phone_required=phone)

        code_val = str(result.get("code") or "").strip()
        callback_state = str(result.get("state") or "").strip()
        if not code_val:
            raise ReauthError("授权失败：未获取到回调 code", code="missing_callback_code")
        if callback_state and callback_state != state:
            raise ReauthError("授权失败：OAuth state 校验不通过", code="state_mismatch")

        emit("token", f"授权通过，正在换取 token（已耗时 {int(time.monotonic() - started)}s）")
        tokens = oauth_client._exchange_code_for_tokens(  # noqa: SLF001
            code_val,
            code_verifier,
            getattr(chatgpt_client, "ua", "") or None,
            getattr(chatgpt_client, "impersonate", "") or None,
        )
        if not isinstance(tokens, dict) or not tokens.get("access_token"):
            raise ReauthError("Token 交换失败，请稍后重试", code="token_exchange_failed")

        session = {
            "accessToken": tokens.get("access_token"),
            "refreshToken": tokens.get("refresh_token"),
            "idToken": tokens.get("id_token"),
            "email": email,
        }
        emit("build", "组装 CPA 凭据结构")
        payloads = session_to_payloads(session, email)
        item = payloads.get("item") or {}
        if not item.get("refresh_token"):
            raise ReauthError("未拿到 refresh_token，本次登录结果不可用", code="missing_refresh_token")

        elapsed_ms = int((time.monotonic() - started) * 1000)
        return {
            "ok": True,
            "email": item.get("email") or email,
            "plan_type": str(item.get("plan_type") or "unknown").lower() or "unknown",
            "account_id": str(item.get("account_id") or ""),
            "expires_at": str(item.get("expires_at") or ""),
            "elapsed_ms": elapsed_ms,
            "cpa": payloads.get("cpa") or {},
        }
    finally:
        try:
            chatgpt_client.session.close()
        except Exception:  # noqa: BLE001
            pass


def probe_proxy(proxy: str = "", impersonate: str = "chrome133a", timeout: int = 20) -> dict:
    """Check connectivity to auth.openai.com through the configured proxy."""
    started = time.monotonic()
    session = create_http_session(proxy=proxy or None, impersonate=impersonate or "chrome133a")
    try:
        resp = session.get(
            f"{OAUTH_ISSUER}/",
            timeout=max(5, int(timeout or 20)),
            allow_redirects=True,
        )
        return {
            "ok": True,
            "status": resp.status_code,
            "elapsed_ms": int((time.monotonic() - started) * 1000),
        }
    except Exception as exc:  # noqa: BLE001
        return {
            "ok": False,
            "error": f"{type(exc).__name__}: {exc}",
            "elapsed_ms": int((time.monotonic() - started) * 1000),
        }
    finally:
        try:
            session.close()
        except Exception:  # noqa: BLE001
            pass
