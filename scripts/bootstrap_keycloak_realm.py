"""Idempotent Keycloak Admin REST API bootstrapper for the arch03 realm."""

from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path


def _http_json(
    url: str,
    method: str = "GET",
    data: bytes | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict | list | None]:
    req = urllib.request.Request(url, data=data, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            body = resp.read().decode("utf-8")
            return resp.status, json.loads(body) if body else None
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"{method} {url} failed ({exc.code}): {body}") from exc


def get_admin_token(base_url: str, username: str, password: str) -> str:
    payload = urllib.parse.urlencode(
        {
            "grant_type": "password",
            "client_id": "admin-cli",
            "username": username,
            "password": password,
        }
    ).encode("utf-8")
    _, resp = _http_json(
        f"{base_url}/realms/master/protocol/openid-connect/token",
        method="POST",
        data=payload,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    assert isinstance(resp, dict)
    return resp["access_token"]


def ensure_realm(base_url: str, token: str, realm_path: Path, reimport: bool = False) -> None:
    realm_cfg = json.loads(realm_path.read_text(encoding="utf-8"))
    realm_name = realm_cfg["realm"]
    auth_headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
    }

    try:
        _http_json(f"{base_url}/admin/realms/{realm_name}", headers=auth_headers)
        if not reimport:
            print(f"[ok] Realm '{realm_name}' already exists.")
            return
        _http_json(f"{base_url}/admin/realms/{realm_name}", method="DELETE", headers=auth_headers)
        print(f"[ok] Deleted existing realm '{realm_name}' for re-import.")
    except RuntimeError as exc:
        if "(404)" not in str(exc):
            raise

    _http_json(
        f"{base_url}/admin/realms",
        method="POST",
        data=json.dumps(realm_cfg).encode("utf-8"),
        headers=auth_headers,
    )
    print(f"[ok] Imported realm '{realm_name}' from {realm_path}.")


def verify_oidc_and_token_exchange(base_url: str, realm_name: str = "arch03") -> None:
    token_url = f"{base_url}/realms/{realm_name}/protocol/openid-connect/token"

    # 1. Obtain initial user token for alice via agent-a
    user_payload = urllib.parse.urlencode(
        {
            "grant_type": "password",
            "client_id": "agent-a",
            "client_secret": "agent-a-local-secret",
            "username": "alice",
            "password": "alice-local-dev-pass",
            "scope": "openid",
        }
    ).encode("utf-8")
    _, user_tok = _http_json(
        token_url,
        method="POST",
        data=user_payload,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    assert isinstance(user_tok, dict) and "access_token" in user_tok
    print("[ok] Obtained initial OIDC access token for user 'alice' via 'agent-a'.")

    # 2. Verify RFC 8693 Token Exchange: agent-a exchanges alice's token for target agent-b
    exchange_payload = urllib.parse.urlencode(
        {
            "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
            "client_id": "agent-a",
            "client_secret": "agent-a-local-secret",
            "subject_token": user_tok["access_token"],
            "subject_token_type": "urn:ietf:params:oauth:token-type:access_token",
            "requested_token_type": "urn:ietf:params:oauth:token-type:access_token",
            "audience": "agent-b",
        }
    ).encode("utf-8")
    _, ex_tok = _http_json(
        token_url,
        method="POST",
        data=exchange_payload,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    assert isinstance(ex_tok, dict) and "access_token" in ex_tok
    print("[ok] Verified RFC 8693 Standard Token Exchange (agent-a -> audience agent-b).")


def main() -> int:
    base_url = os.getenv("KEYCLOAK_BASE_URL", "http://127.0.0.1:8080").rstrip("/")
    admin_user = os.getenv("KC_ADMIN_USER", "admin")
    admin_pass = os.getenv("KC_ADMIN_PASSWORD", "arch03_local_kc_admin_2026")
    realm_path = Path(__file__).resolve().parent.parent / "architecture_03" / "identity-provider" / "realm-arch03.json"

    reimport = "--reimport" in sys.argv
    token = get_admin_token(base_url, admin_user, admin_pass)
    ensure_realm(base_url, token, realm_path, reimport=reimport)
    verify_oidc_and_token_exchange(base_url)
    return 0


if __name__ == "__main__":
    sys.exit(main())
