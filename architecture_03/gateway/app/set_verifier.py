"""
RFC 8417 JWS-signed Security Event Token (SET) verifier and replay cache
for mcp-gateway (:8002).
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any

import jwt

from .jwks_client import JWKSClient, TokenValidationError

ALLOWED_SET_ALGORITHMS: frozenset[str] = frozenset({"ES256", "ES384", "ES512", "RS256"})
CAEP_SESSION_REVOKED_URI = (
    "https://schemas.openid.net/secevent/caep/event-type/session-revoked"
)
SSF_VERIFICATION_URI = (
    "https://schemas.openid.net/secevent/ssf/event-type/verification"
)
SNAPSHOT_EVENT_KEY = "snapshot"


class SETValidationError(Exception):
    """Raised when RFC 8417 SET verification fails."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True, slots=True)
class VerifiedSETEvent:
    """Validated SET payload extracted by `SETVerifier`."""

    kind: str  # "revocation" | "heartbeat"
    jti: str
    kid: str
    seq: int
    revoked_jtis: list[str]
    revoked_delegation_ids: list[str]


class SETReplayCache:
    """Bounded in-memory TTL cache preventing SET `jti` replay."""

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
        expires_at: float,
        now: float | None = None,
    ) -> bool:
        """Return True if `jti` is fresh and recorded; False if replayed."""
        current = now if now is not None else time.time()
        existing_exp = self._seen.get(jti)
        if existing_exp is not None and existing_exp > current:
            return False
        self._prune(current)
        self._seen[jti] = expires_at
        return True

    def __len__(self) -> int:
        return len(self._seen)


class SETVerifier:
    """Verifies RFC 8417 `typ=secevent+jwt` JWS SETs from revocation-broker."""

    def __init__(
        self,
        *,
        jwks_client: JWKSClient,
        allowed_issuers: tuple[str, ...],
        expected_audience: str = "mcp-gateway",
        max_age_sec: int = 300,
        clock_skew_sec: int = 10,
        replay_cache: SETReplayCache | None = None,
    ) -> None:
        self._jwks_client = jwks_client
        self._allowed_issuers = allowed_issuers
        self._expected_audience = expected_audience
        self._max_age_sec = max_age_sec
        self._clock_skew_sec = clock_skew_sec
        self._replay_cache = replay_cache or SETReplayCache()

    @property
    def replay_cache(self) -> SETReplayCache:
        return self._replay_cache

    async def verify_set(
        self,
        raw_jwt: str,
        *,
        now_epoch: float | None = None,
    ) -> VerifiedSETEvent:
        """Verify JWS signature, typ, alg, kid, iss, aud, iat/exp, and jti replay."""
        try:
            header = jwt.get_unverified_header(raw_jwt)
        except jwt.InvalidTokenError as exc:
            raise SETValidationError("malformed_set_header") from exc

        if header.get("typ") != "secevent+jwt":
            raise SETValidationError("invalid_set_typ")

        alg = header.get("alg")
        if not isinstance(alg, str) or alg not in ALLOWED_SET_ALGORITHMS:
            raise SETValidationError("disallowed_set_alg")

        kid = header.get("kid")
        if not isinstance(kid, str) or not kid:
            raise SETValidationError("missing_set_kid")

        try:
            signing_key = await self._jwks_client.get_signing_key(kid)
        except TokenValidationError as exc:
            raise SETValidationError(exc.reason) from exc
        except Exception as exc:
            raise SETValidationError(f"set_jwks_fetch_failed:{type(exc).__name__}") from exc

        try:
            payload: dict[str, Any] = jwt.decode(
                raw_jwt,
                signing_key,
                algorithms=[alg],
                audience=self._expected_audience if self._expected_audience else None,
                issuer=list(self._allowed_issuers) if self._allowed_issuers else None,
                options={"require": ["iss", "aud", "iat", "jti", "events"]},
            )
        except jwt.ExpiredSignatureError as exc:
            raise SETValidationError("set_expired") from exc
        except jwt.InvalidAudienceError as exc:
            raise SETValidationError("invalid_set_audience") from exc
        except jwt.InvalidIssuerError as exc:
            raise SETValidationError("invalid_set_issuer") from exc
        except jwt.MissingRequiredClaimError as exc:
            raise SETValidationError(f"missing_set_claim:{exc.claim}") from exc
        except jwt.InvalidTokenError as exc:
            raise SETValidationError("invalid_set_signature") from exc

        jti = payload.get("jti")
        if not isinstance(jti, str) or not jti:
            raise SETValidationError("invalid_set_jti")

        iat = payload.get("iat")
        if not isinstance(iat, (int, float)) or isinstance(iat, bool):
            raise SETValidationError("set_iat_out_of_window")

        now = now_epoch if now_epoch is not None else time.time()
        if iat < (now - self._max_age_sec) or iat > (now + self._clock_skew_sec):
            raise SETValidationError("set_iat_out_of_window")

        events = payload.get("events")
        if not isinstance(events, dict):
            raise SETValidationError("invalid_set_events")

        if not self._replay_cache.check_and_record(
            jti=jti,
            expires_at=float(iat) + self._max_age_sec + self._clock_skew_sec,
            now=now,
        ):
            raise SETValidationError("set_jti_replay")

        if CAEP_SESSION_REVOKED_URI in events:
            ev = events[CAEP_SESSION_REVOKED_URI]
            if not isinstance(ev, dict) or "seq" not in ev:
                raise SETValidationError("invalid_caep_event_payload")
            return VerifiedSETEvent(
                kind="revocation",
                jti=jti,
                kid=kid,
                seq=int(ev["seq"]),
                revoked_jtis=[str(x) for x in ev.get("revoked_jtis", [])],
                revoked_delegation_ids=[
                    str(x) for x in ev.get("revoked_delegation_ids", [])
                ],
            )

        if SSF_VERIFICATION_URI in events:
            ev = events[SSF_VERIFICATION_URI]
            if not isinstance(ev, dict) or "head_seq" not in ev:
                raise SETValidationError("invalid_heartbeat_event_payload")
            return VerifiedSETEvent(
                kind="heartbeat",
                jti=jti,
                kid=kid,
                seq=int(ev["head_seq"]),
                revoked_jtis=[],
                revoked_delegation_ids=[],
            )

        if SNAPSHOT_EVENT_KEY in events:
            ev = events[SNAPSHOT_EVENT_KEY]
            if (
                not isinstance(ev, dict)
                or "head_seq" not in ev
                or not isinstance(ev.get("revoked_delegation_ids"), list)
                or not isinstance(ev.get("revoked_jtis"), list)
            ):
                raise SETValidationError("invalid_snapshot_event_payload")
            return VerifiedSETEvent(
                kind="snapshot",
                jti=jti,
                kid=kid,
                seq=int(ev["head_seq"]),
                revoked_jtis=[str(x) for x in ev["revoked_jtis"]],
                revoked_delegation_ids=[str(x) for x in ev["revoked_delegation_ids"]],
            )

        raise SETValidationError("unsupported_set_event_type")
