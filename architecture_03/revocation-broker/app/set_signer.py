"""
RFC 8417 JWS-signed Security Event Token (SET) signer and JWKS keyring
for revocation-broker (:8001).
"""

from __future__ import annotations

import base64
import json
import time
from dataclasses import dataclass
from typing import Any
from uuid import uuid4

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from .models import CAEPStreamEvent, EventsSnapshotResponse

CAEP_SESSION_REVOKED_URI = (
    "https://schemas.openid.net/secevent/caep/event-type/session-revoked"
)
SSF_VERIFICATION_URI = (
    "https://schemas.openid.net/secevent/ssf/event-type/verification"
)
SNAPSHOT_EVENT_KEY = "snapshot"


def _b64url_nopad(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _int_to_b64url_32(val: int) -> str:
    return _b64url_nopad(val.to_bytes(32, byteorder="big"))


def _ec_public_jwk(public_key: ec.EllipticCurvePublicKey, kid: str) -> dict[str, str]:
    nums = public_key.public_numbers()
    return {
        "kty": "EC",
        "crv": "P-256",
        "x": _int_to_b64url_32(nums.x),
        "y": _int_to_b64url_32(nums.y),
        "kid": kid,
        "use": "sig",
        "alg": "ES256",
    }


@dataclass(frozen=True, slots=True)
class _SigningKey:
    kid: str
    private_key: ec.EllipticCurvePrivateKey
    public_jwk: dict[str, str]


class SETKeyRing:
    """Manages active ES256 signing key and retained rotated public JWKs."""

    def __init__(
        self,
        *,
        issuer: str = "http://revocation-broker:8001",
        audience: str = "mcp-gateway",
        ttl_sec: int = 300,
        private_key_pem: str | None = None,
        kid: str | None = None,
        previous_jwks_json: str | None = None,
        max_retained: int = 5,
    ) -> None:
        self._issuer = issuer
        self._audience = audience
        self._ttl_sec = ttl_sec
        self._max_retained = max(1, max_retained)
        self._retained_jwks: list[dict[str, Any]] = []

        if private_key_pem:
            loaded = serialization.load_pem_private_key(
                private_key_pem.encode("utf-8"), password=None
            )
            if not isinstance(loaded, ec.EllipticCurvePrivateKey):
                raise ValueError("SET_SIGNING_PRIVATE_KEY_PEM must be an EC private key")
            priv = loaded
        else:
            priv = ec.generate_private_key(ec.SECP256R1())

        active_kid = kid or f"broker-es256-{uuid4().hex[:8]}"
        self._active = _SigningKey(
            kid=active_kid,
            private_key=priv,
            public_jwk=_ec_public_jwk(priv.public_key(), active_kid),
        )

        if previous_jwks_json:
            parsed = json.loads(previous_jwks_json)
            keys = parsed.get("keys", []) if isinstance(parsed, dict) else parsed
            if isinstance(keys, list):
                for item in keys[: self._max_retained]:
                    if isinstance(item, dict):
                        self._retained_jwks.append(item)

    @property
    def active_kid(self) -> str:
        return self._active.kid

    @property
    def retained_kids(self) -> list[str]:
        return [str(k.get("kid", "")) for k in self._retained_jwks]

    def rotate_key(self, new_kid: str | None = None) -> str:
        """Rotate to a fresh ES256 keypair, retaining the previous public JWK."""
        self._retained_jwks.insert(0, self._active.public_jwk)
        if len(self._retained_jwks) > self._max_retained:
            self._retained_jwks = self._retained_jwks[: self._max_retained]

        priv = ec.generate_private_key(ec.SECP256R1())
        kid = new_kid or f"broker-es256-{uuid4().hex[:8]}"
        self._active = _SigningKey(
            kid=kid,
            private_key=priv,
            public_jwk=_ec_public_jwk(priv.public_key(), kid),
        )
        return kid

    def get_jwks(self) -> dict[str, list[dict[str, Any]]]:
        """Return RFC 7517 JWKS containing active and retained public keys."""
        return {"keys": [self._active.public_jwk, *self._retained_jwks]}

    def sign_revocation_set(
        self,
        event: CAEPStreamEvent,
        *,
        iat: int | None = None,
    ) -> str:
        """Sign a `CAEPStreamEvent` as an RFC 8417 `typ=secevent+jwt` JWS."""
        now = iat if iat is not None else int(time.time())
        payload: dict[str, Any] = {
            "iss": self._issuer,
            "aud": self._audience,
            "iat": now,
            "exp": now + self._ttl_sec,
            "jti": str(event.event_id),
            "toe": now,
            "sub_id": {
                "format": "opaque",
                "id": str(event.root_delegation_id),
            },
            "events": {
                CAEP_SESSION_REVOKED_URI: {
                    "initiating_entity": "policy",
                    "reason_admin": {"en": event.reason},
                    "event_timestamp": now,
                    "seq": event.seq,
                    "event_type": event.event_type.value,
                    "root_delegation_id": str(event.root_delegation_id),
                    "revoked_delegation_ids": [str(x) for x in event.revoked_delegation_ids],
                    "revoked_jtis": list(event.revoked_jtis),
                    "t0_committed_ns": event.t0_committed_ns,
                    "t1_generated_ns": event.t1_generated_ns,
                }
            },
        }
        return jwt.encode(
            payload,
            self._active.private_key,
            algorithm="ES256",
            headers={"typ": "secevent+jwt", "alg": "ES256", "kid": self._active.kid},
        )

    def sign_heartbeat_set(
        self,
        *,
        head_seq: int,
        server_time_ns: int,
        iat: int | None = None,
    ) -> str:
        """Sign an SSE heartbeat as an RFC 8417 `typ=secevent+jwt` verification SET."""
        now = iat if iat is not None else int(time.time())
        payload: dict[str, Any] = {
            "iss": self._issuer,
            "aud": self._audience,
            "iat": now,
            "exp": now + self._ttl_sec,
            "jti": str(uuid4()),
            "events": {
                SSF_VERIFICATION_URI: {
                    "head_seq": head_seq,
                    "server_time_ns": server_time_ns,
                }
            },
        }
        return jwt.encode(
            payload,
            self._active.private_key,
            algorithm="ES256",
            headers={"typ": "secevent+jwt", "alg": "ES256", "kid": self._active.kid},
        )

    def sign_snapshot_set(
        self,
        snapshot: EventsSnapshotResponse,
        *,
        iat: int | None = None,
    ) -> str:
        """Sign an `EventsSnapshotResponse` as an RFC 8417 `typ=secevent+jwt` JWS."""
        now = iat if iat is not None else int(time.time())
        payload: dict[str, Any] = {
            "iss": self._issuer,
            "aud": self._audience,
            "iat": now,
            "exp": now + self._ttl_sec,
            "jti": str(uuid4()),
            "events": {
                SNAPSHOT_EVENT_KEY: {
                    "head_seq": snapshot.head_seq,
                    "revoked_delegation_ids": [str(x) for x in snapshot.revoked_delegation_ids],
                    "revoked_jtis": list(snapshot.revoked_jtis),
                    "server_time_ns": snapshot.server_time_ns,
                }
            },
        }
        return jwt.encode(
            payload,
            self._active.private_key,
            algorithm="ES256",
            headers={"typ": "secevent+jwt", "alg": "ES256", "kid": self._active.kid},
        )
