"""Unit tests for mock-mcp-server (:8003)."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

os.environ.setdefault("GATEWAY_SECRET", "test-gw-secret")
os.environ.setdefault("MOCK_AUDIT_ADMIN_KEY", "test-audit-admin-key")

SERVICE_ROOT = Path(__file__).resolve().parents[1]
if str(SERVICE_ROOT) not in sys.path:
    sys.path.insert(0, str(SERVICE_ROOT))

# Ensure `app` resolves to mock-resource/app even if another service's `app` was imported earlier.
for _mod_name in list(sys.modules):
    if _mod_name == "app" or _mod_name.startswith("app."):
        del sys.modules[_mod_name]

from app.audit_store import AuditStore  # noqa: E402
from app.main import create_app  # noqa: E402
from app.schemas import ResourceAccessLogEntry  # noqa: E402

AUDIT_HEADERS = {"X-Audit-Admin-Key": "test-audit-admin-key"}


@pytest.fixture(autouse=True)
def _mock_resource_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GATEWAY_SECRET", "test-gw-secret")
    monkeypatch.setenv("MOCK_AUDIT_ADMIN_KEY", "test-audit-admin-key")
    monkeypatch.delenv("GATEWAY_INTERNAL_SECRETS", raising=False)


def test_healthz() -> None:
    app = create_app()
    client = TestClient(app)
    resp = client.get("/healthz")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "ok"
    assert body["service"] == "mock-mcp-server"


def test_bypass_without_gateway_secret_rejected_and_logged(tmp_path: Path) -> None:
    audit_file = tmp_path / "audit.jsonl"
    app = create_app(audit_log_path=str(audit_file))
    client = TestClient(app)

    resp = client.post(
        "/mcp/tools/call",
        json={
            "tool_name": "read_mock_record",
            "arguments": {"record_id": "rec-99"},
            "correlation_id": "corr-bypass-1",
        },
        headers={"X-Token-Jti": "jti-bypass-001"},
    )
    assert resp.status_code == 403
    assert resp.json()["outcome"] == "REJECTED"

    # Bad secret also rejected
    resp_bad = client.post(
        "/mcp/tools/call",
        json={
            "tool_name": "get_status",
            "arguments": {},
            "correlation_id": "corr-bypass-2",
        },
        headers={
            "X-Gateway-Secret": "wrong-secret",
            "X-Token-Jti": "jti-bypass-002",
        },
    )
    assert resp_bad.status_code == 403

    logs_resp = client.get("/api/v1/audit/logs", headers=AUDIT_HEADERS)
    assert logs_resp.status_code == 200
    data = logs_resp.json()
    assert data["total"] == 2
    assert data["rejected"] == 2
    assert data["accepted"] == 0
    assert all(item["via_gateway"] is False for item in data["logs"])
    assert all(item["outcome"] == "REJECTED" for item in data["logs"])

    # Verify JSONL persistence
    lines = audit_file.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 2
    assert json.loads(lines[0])["token_jti"] == "jti-bypass-001"


def test_valid_gateway_calls_and_audit_reset(monkeypatch) -> None:
    monkeypatch.setenv("GATEWAY_SECRET", "test-gw-secret")
    app = create_app()
    client = TestClient(app)
    del_id = str(uuid4())

    for tool, args in [
        ("get_status", {}),
        ("read_mock_record", {"record_id": "rec-42"}),
        ("execute_mock_action", {"action": "quarantine"}),
    ]:
        resp = client.post(
            "/mcp/tools/call",
            json={
                "tool_name": tool,
                "arguments": args,
                "correlation_id": f"corr-{tool}",
                "delegation_id": del_id,
            },
            headers={
                "X-Gateway-Secret": "test-gw-secret",
                "X-Token-Jti": "jti-valid-1234",
                "X-Delegation-Id": del_id,
                "X-Child-Identity": "agent-d",
                "X-Enforcement-Mode": "broker_sse",
            },
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body["decision"] == "ALLOW"
        assert body["resource_audit"]["via_gateway"] is True
        assert body["resource_audit"]["token_jti"] == "jti-valid-1234"

    logs = client.get("/api/v1/audit/logs?outcome=ACCEPTED", headers=AUDIT_HEADERS).json()
    assert logs["count"] == 3
    assert logs["accepted"] == 3

    del_resp = client.delete("/api/v1/audit/logs", headers=AUDIT_HEADERS)
    assert del_resp.status_code == 200
    assert del_resp.json()["cleared"] == 3
    assert client.get("/api/v1/audit/logs", headers=AUDIT_HEADERS).json()["total"] == 0


def test_secret_rotation_and_retired_secret_rejection(monkeypatch) -> None:
    monkeypatch.setenv("GATEWAY_INTERNAL_SECRETS", "secret-new, secret-old")
    app = create_app()
    client = TestClient(app)

    # 1. Both new and old secrets accepted during overlap window
    for idx, secret in enumerate(("secret-new", "secret-old")):
        resp = client.post(
            "/mcp/tools/call",
            json={"tool_name": "get_status", "arguments": {}, "correlation_id": f"rot-ok-{idx}"},
            headers={"X-Gateway-Secret": secret, "X-Token-Jti": f"jti-rot-{idx}"},
        )
        assert resp.status_code == 200
        assert resp.json()["resource_audit"]["via_gateway"] is True

    # 2. Invalid or missing secret rejected with 403 and logged via_gateway=False
    for idx, headers in enumerate(
        (
            {"X-Token-Jti": "jti-rot-missing"},
            {"X-Gateway-Secret": "invalid-secret", "X-Token-Jti": "jti-rot-invalid"},
        )
    ):
        resp_bad = client.post(
            "/mcp/tools/call",
            json={"tool_name": "get_status", "arguments": {}, "correlation_id": f"rot-bad-{idx}"},
            headers=headers,
        )
        assert resp_bad.status_code == 403
        assert resp_bad.json()["outcome"] == "REJECTED"
        assert resp_bad.json()["resource_audit"]["via_gateway"] is False

    # 3. Retire old secret -> old secret now rejected with 403 and via_gateway=False
    monkeypatch.setenv("GATEWAY_INTERNAL_SECRETS", "secret-new")
    resp_retired = client.post(
        "/mcp/tools/call",
        json={"tool_name": "get_status", "arguments": {}, "correlation_id": "rot-retired"},
        headers={"X-Gateway-Secret": "secret-old", "X-Token-Jti": "jti-rot-retired"},
    )
    assert resp_retired.status_code == 403
    assert resp_retired.json()["resource_audit"]["via_gateway"] is False

    resp_new = client.post(
        "/mcp/tools/call",
        json={"tool_name": "get_status", "arguments": {}, "correlation_id": "rot-new-only"},
        headers={"X-Gateway-Secret": "secret-new", "X-Token-Jti": "jti-rot-new-only"},
    )
    assert resp_new.status_code == 200

    logs = client.get("/api/v1/audit/logs?outcome=REJECTED", headers=AUDIT_HEADERS).json()
    assert logs["count"] == 3
    assert all(item["via_gateway"] is False for item in logs["logs"])


def test_missing_gateway_secret_raises_runtime_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GATEWAY_SECRET", raising=False)
    monkeypatch.delenv("GATEWAY_INTERNAL_SECRETS", raising=False)
    monkeypatch.delenv("GATEWAY_SECONDARY_SECRET", raising=False)
    with pytest.raises(RuntimeError, match="GATEWAY_SECRET"):
        create_app()


def test_audit_endpoints_require_admin_key(monkeypatch: pytest.MonkeyPatch) -> None:
    app = create_app()
    client = TestClient(app)

    assert client.get("/api/v1/audit/logs").status_code == 401
    assert client.delete("/api/v1/audit/logs").status_code == 401
    assert client.get("/api/v1/audit/logs", headers={"X-Audit-Admin-Key": "wrong"}).status_code == 403
    assert client.delete("/api/v1/audit/logs", headers={"X-Audit-Admin-Key": "wrong"}).status_code == 403

    monkeypatch.delenv("MOCK_AUDIT_ADMIN_KEY", raising=False)
    assert client.get("/api/v1/audit/logs", headers=AUDIT_HEADERS).status_code == 403
    assert client.delete("/api/v1/audit/logs", headers=AUDIT_HEADERS).status_code == 403


def test_audit_store_bounded_maxlen() -> None:
    store = AuditStore(max_records=3)
    for idx in range(5):
        entry = ResourceAccessLogEntry(
            correlation_id=f"corr-{idx}",
            token_jti=f"jti-{idx}",
            tool_name="get_status",
            via_gateway=True,
            http_status=200,
            t_resource_ns=idx + 1,
        )
        store.record(entry, outcome="ACCEPTED")

    logs = store.list_logs()
    assert len(logs) == 3
    assert [item["token_jti"] for item in logs] == ["jti-2", "jti-3", "jti-4"]
