"""Unit tests for mock-mcp-server (:8003)."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from uuid import uuid4

from fastapi.testclient import TestClient

SERVICE_ROOT = Path(__file__).resolve().parents[1]
if str(SERVICE_ROOT) not in sys.path:
    sys.path.insert(0, str(SERVICE_ROOT))

from app.main import create_app  # noqa: E402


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

    logs_resp = client.get("/api/v1/audit/logs")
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

    logs = client.get("/api/v1/audit/logs?outcome=ACCEPTED").json()
    assert logs["count"] == 3
    assert logs["accepted"] == 3

    del_resp = client.delete("/api/v1/audit/logs")
    assert del_resp.status_code == 200
    assert del_resp.json()["cleared"] == 3
    assert client.get("/api/v1/audit/logs").json()["total"] == 0
