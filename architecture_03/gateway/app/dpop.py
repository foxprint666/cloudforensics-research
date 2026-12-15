"""
RFC 9449 DPoP (Demonstrating Proof of Possession) verifier and replay cache
for mcp-gateway (:8002).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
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
    Validate an RFC 9449 DPoP proof JWT and return the verified `jkt` thumbprint.

    Raises `DPoPValidationError` on any violation.
    """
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

    if not replay_cache.check_and_record(
        jti=jti,
        jkt=computed_jkt,
        expires_at=float(iat) + max_age_sec + clock_skew_sec,
        now=now,
    ):
        raise DPoPValidationError("dpop_proof_replay")

    return computed_jkt
