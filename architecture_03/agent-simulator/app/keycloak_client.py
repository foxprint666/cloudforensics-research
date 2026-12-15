"""Keycloak OIDC & RFC 8693 Token Exchange client for the Multi-Agent Simulator."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

import httpx
import jwt

from .config import SimulatorConfig
from .dpop import DPoPKeyPair

TOKEN_EXCHANGE_GRANT = "urn:ietf:params:oauth:grant-type:token-exchange"
ACCESS_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:access_token"


def sha256_fingerprint(raw_token: str) -> str:
    """Return 64-char lowercase SHA-256 hex digest of a bearer token."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class TokenClaims:
    jti: str
    sub: str
    iss: str
    aud: str
    scope: str
    issued_at: datetime
    expires_at: datetime
    azp: str | None = None
    dpop_jkt: str | None = None


@dataclass(frozen=True)
class IssuedToken:
    """Holds an issued JWT in memory; repr redacts the raw token."""

    raw_token: str
    fingerprint_sha256: str
    claims: TokenClaims
    expires_in: int

    def __repr__(self) -> str:
        return (
            f"IssuedToken(jti={self.claims.jti!r}, sub={self.claims.sub!r}, "
            f"aud={self.claims.aud!r}, fp={self.fingerprint_sha256[:12]}...)"
        )


def extract_token_claims(raw_token: str) -> TokenClaims:
    """Decode JWT payload without signature verification to extract lineage metadata."""
    payload: dict[str, Any] = jwt.decode(
        raw_token,
        options={"verify_signature": False, "verify_exp": False, "verify_aud": False},
    )
    raw_aud = payload.get("aud", "")
    if isinstance(raw_aud, list):
        aud_str = ",".join(str(a) for a in raw_aud) if raw_aud else ""
    else:
        aud_str = str(raw_aud)

    jti = str(payload.get("jti") or sha256_fingerprint(raw_token)[:32])
    sub = str(payload.get("sub") or "unknown-subject")
    iss = str(payload.get("iss") or "http://keycloak:8080/realms/arch03")
    scope = str(payload.get("scope") or "")
    azp = str(payload["azp"]) if payload.get("azp") else None
    cnf = payload.get("cnf")
    dpop_jkt = str(cnf["jkt"]) if isinstance(cnf, dict) and cnf.get("jkt") else None

    iat_epoch = int(payload.get("iat", 0))
    exp_epoch = int(payload.get("exp", iat_epoch + 900))
    issued_at = datetime.fromtimestamp(iat_epoch, tz=timezone.utc)
    expires_at = datetime.fromtimestamp(exp_epoch, tz=timezone.utc)

    return TokenClaims(
        jti=jti,
        sub=sub,
        iss=iss,
        aud=aud_str or (azp or "arch03"),
        scope=scope,
        issued_at=issued_at,
        expires_at=expires_at,
        azp=azp,
        dpop_jkt=dpop_jkt,
    )


class KeycloakClient:
    """Async OIDC + RFC 8693 Token Exchange client."""

    def __init__(self, config: SimulatorConfig, http_client: httpx.AsyncClient) -> None:
        self._config = config
        self._http = http_client

    async def authenticate_human(
        self,
        username: str | None = None,
        password: str | None = None,
        client_id: str = "agent-a",
        scope: str = "openid",
        dpop_key: DPoPKeyPair | None = None,
    ) -> IssuedToken:
        """Obtain initial OIDC access token for the human principal via password grant."""
        creds = self._config.clients[client_id]
        data = {
            "grant_type": "password",
            "client_id": creds.client_id,
            "client_secret": creds.client_secret,
            "username": username or self._config.human_username,
            "password": password or self._config.human_password,
            "scope": scope,
        }
        headers = {"Content-Type": "application/x-www-form-urlencoded"}
        if dpop_key is not None:
            headers["DPoP"] = dpop_key.build_proof(
                htm="POST",
                htu=self._config.keycloak_token_url,
            )
        resp = await self._http.post(
            self._config.keycloak_token_url,
            data=data,
            headers=headers,
        )
        resp.raise_for_status()
        body = resp.json()
        raw_token = body["access_token"]
        return IssuedToken(
            raw_token=raw_token,
            fingerprint_sha256=sha256_fingerprint(raw_token),
            claims=extract_token_claims(raw_token),
            expires_in=int(body.get("expires_in", 900)),
        )

    async def exchange_token(
        self,
        acting_client_id: str,
        subject_token: str,
        target_audience: str,
        scope: str | None = None,
        dpop_key: DPoPKeyPair | None = None,
    ) -> IssuedToken:
        """Perform RFC 8693 Token Exchange for a downstream agent audience."""
        creds = self._config.clients[acting_client_id]
        data: dict[str, str] = {
            "grant_type": TOKEN_EXCHANGE_GRANT,
            "client_id": creds.client_id,
            "client_secret": creds.client_secret,
            "subject_token": subject_token,
            "subject_token_type": ACCESS_TOKEN_TYPE,
            "requested_token_type": ACCESS_TOKEN_TYPE,
            "audience": target_audience,
        }
        if scope:
            data["scope"] = scope

        headers = {"Content-Type": "application/x-www-form-urlencoded"}
        if dpop_key is not None:
            headers["DPoP"] = dpop_key.build_proof(
                htm="POST",
                htu=self._config.keycloak_token_url,
            )
        resp = await self._http.post(
            self._config.keycloak_token_url,
            data=data,
            headers=headers,
        )
        resp.raise_for_status()
        body = resp.json()
        raw_token = body["access_token"]
        return IssuedToken(
            raw_token=raw_token,
            fingerprint_sha256=sha256_fingerprint(raw_token),
            claims=extract_token_claims(raw_token),
            expires_in=int(body.get("expires_in", 900)),
        )
