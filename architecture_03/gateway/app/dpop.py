"""
RFC 9449 DPoP (Demonstrating Proof of Possession) verifier and replay cache
for mcp-gateway (:8002).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import math
import time
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import jwt

ALLOWED_DPOP_ALGORITHMS: frozenset[str] = frozenset(
    {"ES256", "ES384", "ES512", "RS256", "EdDSA"}
)
_PRIVATE_JWK_FIELDS: frozenset[str] = frozenset({"d", "p", "q", "dp", "dq", "qi", "oth"})


class DPoPValidationError(Exception):
    """Raised when RFC 9449 DPoP proof or binding validation fails."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class DPoPReplayStoreUnavailableError(Exception):
    """Raised when the distributed DPoP replay store (Redis) is unreachable or errors."""

    def __init__(self, reason: str = "DPOP_REPLAY_STORE_UNAVAILABLE") -> None:
        super().__init__(reason)
        self.reason = reason


def _b64url_nopad(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def compute_jwk_thumbprint(jwk_dict: dict[str, Any]) -> str:
    """Compute RFC 7638 SHA-256 JWK thumbprint using only required members per kty."""
    kty = jwk_dict.get("kty")
    if kty == "EC":
        required = ("crv", "kty", "x", "y")
    elif kty == "RSA":
        required = ("e", "kty", "n")
    elif kty == "OKP":
        required = ("crv", "kty", "x")
    else:
        raise DPoPValidationError("invalid_dpop_jwk")

    canonical_obj: dict[str, str] = {}
    for field in required:
        val = jwk_dict.get(field)
        if not isinstance(val, str) or not val:
            raise DPoPValidationError("invalid_dpop_jwk")
        canonical_obj[field] = val

    canonical_json = json.dumps(canonical_obj, separators=(",", ":"), sort_keys=True)
    return _b64url_nopad(hashlib.sha256(canonical_json.encode("utf-8")).digest())


def canonicalize_htu(url: str) -> str:
    """Normalize HTTP URI for RFC 9449 `htu` comparison (strip query/fragment and default ports)."""
    parts = urlsplit(url.strip())
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    port = parts.port
    if port is not None and not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
        netloc = f"{host}:{port}"
    else:
        netloc = host
    return urlunsplit((scheme, netloc, parts.path, "", ""))


def compute_ath(access_token: str) -> str:
    """Compute RFC 9449 Section 4.2 access token hash (`ath`)."""
    return _b64url_nopad(hashlib.sha256(access_token.encode("ascii")).digest())


class DPoPReplayCache:
    """Bounded in-memory TTL cache preventing DPoP proof `(jti, jkt)` replay."""

    def __init__(self, max_entries: int = 100_000) -> None:
        self._max_entries = max(1, max_entries)
        self._seen: dict[str, float] = {}

    def _prune(self, now: float) -> None:
        expired = [k for k, exp in self._seen.items() if exp <= now]
        for k in expired:
            del self._seen[k]
        while len(self._seen) >= self._max_entries:
            oldest_key = next(iter(self._seen))
            del self._seen[oldest_key]

    def check_and_record(
        self,
        *,
        jti: str,
        jkt: str,
        expires_at: float,
        now: float | None = None,
    ) -> bool:
        """
        Return True if `(jti, jkt)` is fresh and recorded; False if replayed.
        """
        current = now if now is not None else time.time()
        key = hashlib.sha256(f"{jti}:{jkt}".encode("utf-8")).hexdigest()
        existing_exp = self._seen.get(key)
        if existing_exp is not None and existing_exp > current:
            return False
        self._prune(current)
        self._seen[key] = expires_at
        return True

    def __len__(self) -> int:
        return len(self._seen)


class RedisDPoPReplayCache:
    """Distributed Redis-backed DPoP proof `(jti, jkt)` replay cache (fail-closed)."""

    def __init__(
        self,
        redis_url: str,
        *,
        client: Any | None = None,
        socket_timeout_sec: float = 1.0,
        key_prefix: str = "dpop:jti:",
    ) -> None:
        self._redis_url = redis_url
        self._key_prefix = key_prefix
        self._owns_client = client is None
        if client is not None:
            self._client = client
        else:
            import redis.asyncio as aioredis

            self._client = aioredis.from_url(
                redis_url,
                socket_connect_timeout=socket_timeout_sec,
                socket_timeout=socket_timeout_sec,
                decode_responses=True,
            )

    async def check_and_record(
        self,
        *,
        jti: str,
        jkt: str,
        expires_at: float,
        now: float | None = None,
    ) -> bool:
        """
        Atomically record `(jti, jkt)` via `SET key 1 EX ttl NX`.
        Returns True if fresh and recorded; False if replayed.
        Raises `DPoPReplayStoreUnavailableError` if Redis is unreachable or errors.
        """
        current = now if now is not None else time.time()
        ttl_sec = max(1, math.ceil(expires_at - current))
        digest = hashlib.sha256(f"{jti}:{jkt}".encode("utf-8")).hexdigest()
        redis_key = f"{self._key_prefix}{digest}"
        try:
            acquired = await self._client.set(redis_key, "1", ex=ttl_sec, nx=True)
        except Exception as exc:
            raise DPoPReplayStoreUnavailableError("DPOP_REPLAY_STORE_UNAVAILABLE") from exc
        return bool(acquired)

    async def ping(self) -> None:
        """Verify Redis connectivity; raise `DPoPReplayStoreUnavailableError` on failure."""
        try:
            await self._client.ping()
        except Exception as exc:
            raise DPoPReplayStoreUnavailableError("DPOP_REPLAY_STORE_UNAVAILABLE") from exc

    async def aclose(self) -> None:
        """Close the owned Redis client if applicable."""
        if self._owns_client and hasattr(self._client, "aclose"):
            await self._client.aclose()


def _validate_dpop_proof_claims(
    proof_jwt: str,
    *,
    access_token: str,
    expected_jkt: str,
    expected_htm: str,
    expected_htu: str,
    max_age_sec: int = 60,
    clock_skew_sec: int = 10,
    now_epoch: float | None = None,
) -> tuple[str, str, float, float]:
    """Validate DPoP JWT header/signature/claims and return `(jti, jkt, expires_at, now)`."""
    if not proof_jwt or not proof_jwt.strip():
        raise DPoPValidationError("missing_dpop_proof")

    try:
        header = jwt.get_unverified_header(proof_jwt)
    except jwt.InvalidTokenError as exc:
        raise DPoPValidationError("malformed_dpop_header") from exc

    if header.get("typ") != "dpop+jwt":
        raise DPoPValidationError("invalid_dpop_typ")

    alg = header.get("alg")
    if not isinstance(alg, str) or alg not in ALLOWED_DPOP_ALGORITHMS:
        raise DPoPValidationError("disallowed_dpop_alg")

    jwk_dict = header.get("jwk")
    if not isinstance(jwk_dict, dict) or any(k in jwk_dict for k in _PRIVATE_JWK_FIELDS):
        raise DPoPValidationError("invalid_dpop_jwk")

    computed_jkt = compute_jwk_thumbprint(jwk_dict)
    if not hmac.compare_digest(computed_jkt, expected_jkt):
        raise DPoPValidationError("dpop_jkt_mismatch")

    try:
        signing_key = jwt.PyJWK.from_dict(jwk_dict).key
        payload = jwt.decode(
            proof_jwt,
            signing_key,
            algorithms=[alg],
            options={"verify_aud": False, "verify_exp": False},
        )
    except jwt.InvalidTokenError as exc:
        raise DPoPValidationError("invalid_dpop_signature") from exc

    jti = payload.get("jti")
    if not isinstance(jti, str) or not jti:
        raise DPoPValidationError("invalid_dpop_jti")

    iat = payload.get("iat")
    if not isinstance(iat, (int, float)) or isinstance(iat, bool):
        raise DPoPValidationError("dpop_iat_out_of_window")

    now = now_epoch if now_epoch is not None else time.time()
    if iat < (now - max_age_sec) or iat > (now + clock_skew_sec):
        raise DPoPValidationError("dpop_iat_out_of_window")

    htm = payload.get("htm")
    if not isinstance(htm, str) or htm.upper() != expected_htm.upper():
        raise DPoPValidationError("dpop_htm_mismatch")

    htu = payload.get("htu")
    if not isinstance(htu, str) or canonicalize_htu(htu) != canonicalize_htu(expected_htu):
        raise DPoPValidationError("dpop_htu_mismatch")

    ath = payload.get("ath")
    expected_ath = compute_ath(access_token)
    if not isinstance(ath, str) or not hmac.compare_digest(ath, expected_ath):
        raise DPoPValidationError("dpop_ath_mismatch")

    expires_at = float(iat) + max_age_sec + clock_skew_sec
    return jti, computed_jkt, expires_at, now


def verify_dpop_proof(
    proof_jwt: str,
    *,
    access_token: str,
    expected_jkt: str,
    expected_htm: str,
    expected_htu: str,
    replay_cache: DPoPReplayCache,
    max_age_sec: int = 60,
    clock_skew_sec: int = 10,
    now_epoch: float | None = None,
) -> str:
    """
    Validate an RFC 9449 DPoP proof JWT (in-memory replay cache) and return `jkt`.

    Raises `DPoPValidationError` on any violation.
    """
    jti, computed_jkt, expires_at, now = _validate_dpop_proof_claims(
        proof_jwt,
        access_token=access_token,
        expected_jkt=expected_jkt,
        expected_htm=expected_htm,
        expected_htu=expected_htu,
        max_age_sec=max_age_sec,
        clock_skew_sec=clock_skew_sec,
        now_epoch=now_epoch,
    )
    if not replay_cache.check_and_record(
        jti=jti,
        jkt=computed_jkt,
        expires_at=expires_at,
        now=now,
    ):
        raise DPoPValidationError("dpop_proof_replay")
    return computed_jkt


async def verify_dpop_proof_async(
    proof_jwt: str,
    *,
    access_token: str,
    expected_jkt: str,
    expected_htm: str,
    expected_htu: str,
    replay_cache: DPoPReplayCache | RedisDPoPReplayCache,
    max_age_sec: int = 60,
    clock_skew_sec: int = 10,
    now_epoch: float | None = None,
) -> str:
    """
    Validate an RFC 9449 DPoP proof JWT using either in-memory or Redis replay cache.

    Raises `DPoPValidationError` on proof/replay failure and
    `DPoPReplayStoreUnavailableError` if Redis fails.
    """
    jti, computed_jkt, expires_at, now = _validate_dpop_proof_claims(
        proof_jwt,
        access_token=access_token,
        expected_jkt=expected_jkt,
        expected_htm=expected_htm,
        expected_htu=expected_htu,
        max_age_sec=max_age_sec,
        clock_skew_sec=clock_skew_sec,
        now_epoch=now_epoch,
    )
    if isinstance(replay_cache, RedisDPoPReplayCache):
        fresh = await replay_cache.check_and_record(
            jti=jti,
            jkt=computed_jkt,
            expires_at=expires_at,
            now=now,
        )
    else:
        fresh = replay_cache.check_and_record(
            jti=jti,
            jkt=computed_jkt,
            expires_at=expires_at,
            now=now,
        )
    if not fresh:
        raise DPoPValidationError("dpop_proof_replay")
    return computed_jkt
