"""Local loopback HTTP worker for cpa-codex-reauth plugin."""

from __future__ import annotations

import hmac
import os
import secrets
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Header, HTTPException, Request
from pydantic import BaseModel, Field

from reauth_runner import DEFAULT_IMPERSONATES, ReauthError, ReauthRequest, probe_proxy, run_reauth

WORKER_VERSION = "0.1.2"
JOB_TTL_SECONDS = 600


class _TokenProvider:
    """Reads worker bearer token from env or a mounted file (hot-reloaded on mtime change)."""

    def __init__(self) -> None:
        self._env_token = str(os.environ.get("WORKER_TOKEN", "") or "").strip()
        self._token_file = str(os.environ.get("WORKER_TOKEN_FILE", "") or "").strip()
        self._cached_token = self._env_token
        self._cached_mtime = -1.0
        self._lock = threading.Lock()

    def current(self) -> str:
        if self._env_token:
            return self._env_token
        if not self._token_file:
            return ""
        path = Path(self._token_file)
        with self._lock:
            try:
                mtime = path.stat().st_mtime
                if mtime != self._cached_mtime:
                    self._cached_token = path.read_text(encoding="utf-8").strip()
                    self._cached_mtime = mtime
            except OSError:
                return self._cached_token
            return self._cached_token


@dataclass
class _JobState:
    job_id: str
    email: str
    status: str = "running"  # running | done | error
    step: str = "queued"
    step_label: str = "等待启动"
    steps: list[dict[str, Any]] = field(default_factory=list)
    created_at: float = field(default_factory=time.time)
    finished_at: float = 0.0
    result: dict[str, Any] | None = None
    error: str = ""
    error_code: str = ""
    phone_required: bool = False


class _JobStore:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._jobs: dict[str, _JobState] = {}

    def _prune_locked(self) -> None:
        now = time.time()
        expired = [
            jid
            for jid, job in self._jobs.items()
            if job.finished_at > 0 and (now - job.finished_at) > JOB_TTL_SECONDS
        ]
        for jid in expired:
            self._jobs.pop(jid, None)

    def create(self, email: str) -> _JobState:
        job_id = secrets.token_hex(12)
        job = _JobState(job_id=job_id, email=email)
        with self._lock:
            self._prune_locked()
            self._jobs[job_id] = job
        return job

    def update_step(self, job_id: str, step: str, label: str) -> None:
        with self._lock:
            job = self._jobs.get(job_id)
            if not job:
                return
            job.step = step
            job.step_label = label
            job.steps.append({"step": step, "message": label, "at": int(time.time())})

    def finish_ok(self, job_id: str, result: dict[str, Any]) -> None:
        with self._lock:
            job = self._jobs.get(job_id)
            if not job:
                return
            job.status = "done"
            job.step = "done"
            job.step_label = "登录成功"
            job.result = result
            job.finished_at = time.time()

    def finish_error(self, job_id: str, message: str, *, code: str = "reauth_failed", phone_required: bool = False) -> None:
        with self._lock:
            job = self._jobs.get(job_id)
            if not job:
                return
            job.status = "error"
            job.step = "error"
            job.step_label = message
            job.error = message
            job.error_code = code
            job.phone_required = phone_required
            job.finished_at = time.time()

    def snapshot(self, job_id: str, *, consume: bool = False) -> dict[str, Any] | None:
        with self._lock:
            self._prune_locked()
            job = self._jobs.get(job_id)
            if not job:
                return None
            payload: dict[str, Any] = {
                "job_id": job.job_id,
                "email": job.email,
                "status": job.status,
                "step": job.step,
                "step_label": job.step_label,
                "steps": list(job.steps),
            }
            if job.status == "done" and job.result is not None:
                payload.update(job.result)
                if consume:
                    # Drop raw token payload from memory once handed off to CPA plugin.
                    self._jobs.pop(job_id, None)
            elif job.status == "error":
                payload["ok"] = False
                payload["error"] = job.error
                payload["error_code"] = job.error_code
                payload["phone_required"] = job.phone_required
                if consume:
                    self._jobs.pop(job_id, None)
            return payload


class ReauthPayload(BaseModel):
    email: str = Field(..., min_length=3)
    password: str = Field(..., min_length=1)
    totp_secret: str = ""
    proxy: str = ""
    impersonates: str = ""
    totp_period: int = 30
    preferred_account_id: str = ""
    preferred_plan_type: str = ""


class ProbePayload(BaseModel):
    proxy: str = ""
    impersonate: str = "chrome133a"
    timeout: int = 20


def create_app() -> FastAPI:
    app = FastAPI(title="cpa-reauth-worker", docs_url=None, redoc_url=None, openapi_url=None)
    tokens = _TokenProvider()
    jobs = _JobStore()
    default_proxy = str(os.environ.get("REAUTH_PROXY", "http://127.0.0.1:17890") or "").strip()
    default_impersonates = str(os.environ.get("REAUTH_IMPERSONATES", DEFAULT_IMPERSONATES) or DEFAULT_IMPERSONATES).strip()

    def require_auth(x_worker_token: str | None) -> None:
        expected = tokens.current()
        if not expected:
            return
        supplied = str(x_worker_token or "").strip()
        if not supplied or not hmac.compare_digest(supplied, expected):
            raise HTTPException(status_code=401, detail="invalid worker token")

    def to_request(payload: ReauthPayload) -> ReauthRequest:
        return ReauthRequest(
            email=payload.email.strip().lower(),
            password=payload.password,
            totp_secret=payload.totp_secret.strip(),
            proxy=(payload.proxy or default_proxy).strip(),
            impersonates=(payload.impersonates or default_impersonates).strip(),
            totp_period=payload.totp_period or 30,
            preferred_account_id=payload.preferred_account_id.strip(),
            preferred_plan_type=payload.preferred_plan_type.strip(),
        )

    @app.get("/health")
    def health(x_worker_token: str | None = Header(default=None)) -> dict[str, Any]:
        require_auth(x_worker_token)
        return {
            "ok": True,
            "version": WORKER_VERSION,
            "default_proxy_configured": bool(default_proxy),
            "impersonates": default_impersonates,
        }

    @app.post("/probe")
    def probe(payload: ProbePayload, x_worker_token: str | None = Header(default=None)) -> dict[str, Any]:
        require_auth(x_worker_token)
        return probe_proxy(
            proxy=(payload.proxy or default_proxy).strip(),
            impersonate=payload.impersonate or "chrome133a",
            timeout=payload.timeout or 20,
        )

    @app.post("/jobs")
    def start_job(payload: ReauthPayload, x_worker_token: str | None = Header(default=None)) -> dict[str, Any]:
        require_auth(x_worker_token)
        req = to_request(payload)
        job = jobs.create(req.email)

        def worker() -> None:
            try:
                res = run_reauth(
                    req,
                    on_step=lambda step, msg: jobs.update_step(job.job_id, step, msg),
                )
                jobs.finish_ok(job.job_id, res)
            except ReauthError as exc:
                jobs.finish_error(
                    job.job_id,
                    str(exc),
                    code=exc.code,
                    phone_required=exc.phone_required,
                )
            except Exception as exc:  # noqa: BLE001
                jobs.finish_error(job.job_id, f"内部异常：{type(exc).__name__}", code="internal_error")

        threading.Thread(target=worker, daemon=True, name=f"reauth-{job.job_id[:8]}").start()
        return {"ok": True, "job_id": job.job_id, "status": "running"}

    @app.get("/jobs/{job_id}")
    def get_job(
        job_id: str,
        consume: bool = False,
        x_worker_token: str | None = Header(default=None),
    ) -> dict[str, Any]:
        require_auth(x_worker_token)
        snap = jobs.snapshot(job_id, consume=consume)
        if snap is None:
            raise HTTPException(status_code=404, detail="job not found")
        return snap

    @app.post("/reauth")
    def sync_reauth(payload: ReauthPayload, x_worker_token: str | None = Header(default=None)) -> dict[str, Any]:
        require_auth(x_worker_token)
        req = to_request(payload)
        steps: list[dict[str, Any]] = []
        try:
            res = run_reauth(
                req,
                on_step=lambda step, msg: steps.append({"step": step, "message": msg, "at": int(time.time())}),
            )
            res["steps"] = steps
            return res
        except ReauthError as exc:
            return {
                "ok": False,
                "email": req.email,
                "error": str(exc),
                "error_code": exc.code,
                "phone_required": exc.phone_required,
                "steps": steps,
            }

    return app


app = create_app()
