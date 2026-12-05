"""Unit tests for cpa-reauth-worker."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from reauth_runner import ReauthError, ReauthRequest, select_preferred_workspace


class WorkspaceSelectionTest(unittest.TestCase):
    def test_prefers_exact_account_id(self) -> None:
        workspaces = [
            {"id": "11111111-1111-1111-1111-111111111111", "kind": "PERSONAL"},
            {"id": "00000000-0000-4000-8000-000000000002", "kind": "ORGANIZATION"},
        ]
        picked = select_preferred_workspace(
            workspaces,
            preferred_account_id="00000000-0000-4000-8000-000000000002",
            preferred_plan_type="team",
        )
        self.assertEqual(picked, "00000000-0000-4000-8000-000000000002")

    def test_prefers_team_workspace_when_no_exact_match(self) -> None:
        workspaces = [
            {"id": "11111111-1111-1111-1111-111111111111", "kind": "PERSONAL"},
            {"id": "22222222-2222-2222-2222-222222222222", "kind": "ORGANIZATION"},
        ]
        picked = select_preferred_workspace(
            workspaces,
            preferred_account_id="99999999-9999-9999-9999-999999999999",
            preferred_plan_type="team",
        )
        self.assertEqual(picked, "22222222-2222-2222-2222-222222222222")

    def test_prefer_team_picks_org_and_falls_back_for_personal_only(self) -> None:
        mixed = [
            {"id": "11111111-1111-1111-1111-111111111111", "structure": "personal", "title": "Personal"},
            {"id": "33333333-3333-3333-3333-333333333333", "structure": "workspace", "title": "My Team"},
        ]
        self.assertEqual(
            select_preferred_workspace(mixed, preferred_plan_type="prefer_team"),
            "33333333-3333-3333-3333-333333333333",
        )
        personal_only = [
            {"id": "11111111-1111-1111-1111-111111111111", "structure": "personal", "title": "Personal"},
        ]
        self.assertEqual(
            select_preferred_workspace(personal_only, preferred_plan_type="prefer_team"),
            "11111111-1111-1111-1111-111111111111",
        )

    def test_skips_deactivated_workspace(self) -> None:
        workspaces = [
            {"id": "11111111-1111-1111-1111-111111111111", "kind": "ORGANIZATION", "is_deactivated": True},
            {"id": "22222222-2222-2222-2222-222222222222", "kind": "ORGANIZATION", "is_deactivated": False},
        ]
        picked = select_preferred_workspace(workspaces, preferred_plan_type="team")
        self.assertEqual(picked, "22222222-2222-2222-2222-222222222222")


class WorkerApiTest(unittest.TestCase):
    def test_health_and_jobs_require_token(self) -> None:
        try:
            from fastapi.testclient import TestClient
        except Exception:
            self.skipTest("fastapi/httpx not installed in host python")

        with tempfile.TemporaryDirectory() as tmpdir:
            token_path = Path(tmpdir) / "worker.token"
            token_path.write_text("secret-token-123\n", encoding="utf-8")
            with mock.patch.dict(os.environ, {"WORKER_TOKEN_FILE": str(token_path), "WORKER_TOKEN": ""}, clear=False):
                from server import create_app

                client = TestClient(create_app())
                self.assertEqual(client.get("/health").status_code, 401)
                self.assertEqual(client.get("/health", headers={"X-Worker-Token": "wrong"}).status_code, 401)
                ok_resp = client.get("/health", headers={"X-Worker-Token": "secret-token-123"})
                self.assertEqual(ok_resp.status_code, 200)
                self.assertTrue(ok_resp.json()["ok"])


if __name__ == "__main__":
    unittest.main()
