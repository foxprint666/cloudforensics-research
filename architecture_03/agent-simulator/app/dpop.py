"""
RFC 9449 DPoP (Demonstrating Proof of Possession) keypair and proof builder
for the Architecture 03 Multi-Agent Simulator.
"""

from __future__ import annotations

import base64
import hashlib
import json
import time
from typing import Any
from urllib.parse import urlsplit, urlunsplit
from uuid import uuid4

import jwt
from cryptography.hazmat.primitives.asymmetric import ec


def _b64url_nopad(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _int_to_b64url_32(val: int) -> str:
    return _b64url_nopad(val.to_bytes(32, byteorder="big"))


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
        raise ValueError(f"Unsupported JWK kty: {kty!r}")

    canonical_obj: dict[str, str] = {}
    for field in required:
        val = jwk_dict.get(field)
        if not isinstance(val, str) or not val:
            raise ValueError(f"Missing or invalid required JWK member: {field}")
        canonical_obj[field] = val

    canonical_json = json.dumps(canonical_obj, separators=(",", ":"), sort_keys=True)
    digest = hashlib.sha256(canonical_json.encode("utf-8")).digest()
    return _b64url_nopad(digest)


def compute_ath(access_token: str) -> str:
    """Compute RFC 9449 Section 4.2 access token hash (`ath`)."""
    return _b64url_nopad(hashlib.sha256(access_token.encode("ascii")).digest())


def canonicalize_htu(url: str) -> str:
    """Strip query string and fragment per RFC 9449 Section 4.2."""
    parts = urlsplit(url.strip())
    return urlunsplit((parts.scheme.lower(), parts.netloc.lower(), parts.path, "", ""))


class DPoPKeyPair:
    """In-memory ephemeral EC P-256 keypair for RFC 9449 DPoP proof signing."""

    def __init__(self, private_key: ec.EllipticCurvePrivateKey | None = None) -> None:
        self._private_key = private_key or ec.generate_private_key(ec.SECP256R1())
        pub_numbers = self._private_key.public_key().public_numbers()
        self._public_jwk: dict[str, str] = {
            "kty": "EC",
            "crv": "P-256",
            "x": _int_to_b64url_32(pub_numbers.x),
            "y": _int_to_b64url_32(pub_numbers.y),
        }
        self._jkt = compute_jwk_thumbprint(self._public_jwk)

    @property
    def public_jwk(self) -> dict[str, str]:
        return dict(self._public_jwk)

    @property
    def jkt(self) -> str:
        return self._jkt

    def build_proof(
        self,
        *,
        htm: str,
        htu: str,
        access_token: str | None = None,
        iat: int | None = None,
        jti: str | None = None,
    ) -> str:
        """Build and ES256-sign a `typ=dpop+jwt` proof."""
        now = iat if iat is not None else int(time.time())
        payload: dict[str, Any] = {
            "jti": jti or str(uuid4()),
            "htm": htm.upper(),
            "htu": canonicalize_htu(htu),
            "iat": now,
        }
        if access_token is not None:
            payload["ath"] = compute_ath(access_token)

        headers = {
            "typ": "dpop+jwt",
            "alg": "ES256",
            "jwk": self.public_jwk,
        }
        return jwt.encode(
            payload,
            self._private_key,
            algorithm="ES256",
            headers=headers,
        )
