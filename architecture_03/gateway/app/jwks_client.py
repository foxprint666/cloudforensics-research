"""
Async JWKS client and JWT verifier for mcp-gateway (:8002).

Fetches and caches Keycloak JWKS, verifies RS256/ES256 signatures, `iss`, `aud`,
`exp`, and extracts `jti`, `delegation_id`, and ancestor chain claims.
Never logs raw bearer tokens.
"""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass
from typing import Any

import httpx
import jwt
from jwt import PyJWKSet

from .schemas import EnforcementDecision

ALLOWED_ALGORITHMS = ["RS256", "RS384", "RS512", "ES256", "ES384", "ES512"]


@dataclass(frozen=True, slots=True)
class VerifiedTokenClaims:
    """Validated claims extracted from a bearer JWT."""

    jti: str
    sub: str | None
    iss: str | None
    aud: str | list[str] | None
    exp: int
    delegation_id: str | None
    child_identity: str | None
    ancestors: tuple[str, ...]
    dpop_jkt: str | None


class TokenValidationError(Exception):
    """Raised when JWT validation fails."""

    def __init__(self, decision: EnforcementDecision, reason: str) -> None:
        super().__init__(reason)
        self.decision = decision
        self.reason = reason


class JWKSClient:
    """Async JWKS fetcher with TTL caching and kid-miss refresh."""

    def __init__(
        self,
        jwks_url: str,
        http_client: httpx.AsyncClient,
        *,
        cache_ttl_sec: int = 300,
        min_refresh_interval_sec: float = 5.0,
    ) -> None:
        self._jwks_url = jwks_url
        self._http_client = http_client
        self._cache_ttl_sec = cache_ttl_sec
        self._min_refresh_interval_sec = min_refresh_interval_sec
        self._lock = asyncio.Lock()
        self._jwk_set: PyJWKSet | None = None
        self._fetched_at_mono: float = 0.0

    def set_jwks_for_testing(self, jwks_dict: dict[str, Any]) -> None:
        """Inject a JWKS dictionary directly (for unit tests)."""
        self._jwk_set = PyJWKSet.from_dict(jwks_dict)
        self._fetched_at_mono = time.monotonic()

    async def get_signing_key(self, kid: str | None) -> Any:
        """Return the signing key matching `kid`, refreshing JWKS if needed."""
        now = time.monotonic()
        jwk_set = self._jwk_set
        is_expired = jwk_set is None or (now - self._fetched_at_mono) >= self._cache_ttl_sec

        if not is_expired and jwk_set is not None:
            key = self._find_key(jwk_set, kid)
            if key is not None:
                return key

        async with self._lock:
            now = time.monotonic()
            # Re-check after acquiring lock in case another coroutine just refreshed.
            if self._jwk_set is not None and (now - self._fetched_at_mono) < self._cache_ttl_sec:
                key = self._find_key(self._jwk_set, kid)
                if key is not None:
                    return key

            if (now - self._fetched_at_mono) >= self._min_refresh_interval_sec or self._jwk_set is None:
                await self._refresh_locked()

            if self._jwk_set is None:
                raise TokenValidationError(
                    EnforcementDecision.DENY_INVALID, "jwks_unavailable"
                )
            key = self._find_key(self._jwk_set, kid)
            if key is None:
                raise TokenValidationError(
                    EnforcementDecision.DENY_INVALID, f"unknown_signing_kid:{kid}"
                )
            return key

    async def _refresh_locked(self) -> None:
        resp = await self._http_client.get(self._jwks_url, timeout=5.0)
        resp.raise_for_status()
        data = resp.json()
        self._jwk_set = PyJWKSet.from_dict(data)
        self._fetched_at_mono = time.monotonic()

    @staticmethod
    def _find_key(jwk_set: PyJWKSet, kid: str | None) -> Any | None:
        if kid is not None:
            for key in jwk_set.keys:
                if key.key_id == kid:
                    return key.key
            return None
        if len(jwk_set.keys) == 1:
            return jwk_set.keys[0].key
        return None


def _extract_ancestors(payload: dict[str, Any]) -> tuple[str, ...]:
    ancestors: list[str] = []
    for claim_name in ("delegation_chain", "act_chain"):
        raw = payload.get(claim_name)
        if isinstance(raw, list):
            for item in raw:
                if isinstance(item, str) and item:
                    ancestors.append(item)
                elif isinstance(item, dict):
                    for field in ("delegation_id", "jti", "sub"):
                        val = item.get(field)
                        if isinstance(val, str) and val:
                            ancestors.append(val)
    return tuple(ancestors)


async def verify_bearer_jwt(
    token: str,
    jwks_client: JWKSClient,
    *,
    allowed_issuers: tuple[str, ...],
    expected_audience: str | tuple[str, ...],
) -> VerifiedTokenClaims:
    """Verify JWT signature, `iss`, `aud`, `exp`, and required `jti`."""
    try:
        header = jwt.get_unverified_header(token)
    except jwt.InvalidTokenError as exc:
        raise TokenValidationError(
            EnforcementDecision.DENY_INVALID, f"malformed_jwt_header:{type(exc).__name__}"
        ) from exc

    kid = header.get("kid")
    try:
        signing_key = await jwks_client.get_signing_key(kid)
    except TokenValidationError:
        raise
    except Exception as exc:
        raise TokenValidationError(
            EnforcementDecision.DENY_INVALID, f"jwks_fetch_failed:{type(exc).__name__}"
        ) from exc

    try:
        audience_arg: str | list[str] | None = (
            list(expected_audience)
            if isinstance(expected_audience, (tuple, list, set))
            else expected_audience
        )
        payload = jwt.decode(
            token,
            signing_key,
            algorithms=ALLOWED_ALGORITHMS,
            audience=audience_arg if audience_arg else None,
            issuer=list(allowed_issuers) if allowed_issuers else None,
            options={"require": ["exp", "jti"]},
        )
    except jwt.ExpiredSignatureError as exc:
        raise TokenValidationError(
            EnforcementDecision.DENY_EXPIRED, "token_expired"
        ) from exc
    except jwt.InvalidAudienceError as exc:
        raise TokenValidationError(
            EnforcementDecision.DENY_INVALID, "invalid_audience"
        ) from exc
    except jwt.InvalidIssuerError as exc:
        raise TokenValidationError(
            EnforcementDecision.DENY_INVALID, "invalid_issuer"
        ) from exc
    except jwt.MissingRequiredClaimError as exc:
        raise TokenValidationError(
            EnforcementDecision.DENY_INVALID, f"missing_claim:{exc.claim}"
        ) from exc
    except jwt.InvalidTokenError as exc:
        raise TokenValidationError(
            EnforcementDecision.DENY_INVALID, f"invalid_token:{type(exc).__name__}"
        ) from exc

    jti = str(payload["jti"])
    delegation_id = payload.get("delegation_id")
    child_identity = payload.get("azp") or payload.get("client_id") or payload.get("sub")
    cnf = payload.get("cnf")
    dpop_jkt = cnf.get("jkt") if isinstance(cnf, dict) else None

    return VerifiedTokenClaims(
        jti=jti,
        sub=payload.get("sub"),
        iss=payload.get("iss"),
        aud=payload.get("aud"),
        exp=int(payload["exp"]),
        delegation_id=str(delegation_id) if delegation_id else None,
        child_identity=str(child_identity) if child_identity else None,
        ancestors=_extract_ancestors(payload),
        dpop_jkt=str(dpop_jkt) if dpop_jkt else None,
    )
