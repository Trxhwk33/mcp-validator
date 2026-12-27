"""Signed testing-scope artifact.

A Scope can only be obtained by `verify_scope()` succeeding on an ed25519-signed document. The Guard
accepts nothing else. Keys are generated to a path outside the repo (see .env.example).
"""
from __future__ import annotations

import base64
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Mapping
from urllib.parse import urlsplit

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

SCOPE_FORMAT = "second-stone/scope/v1"
REQUIRED = (
    "engagement_id",
    "scope_version",
    "targets",
    "window_start",
    "window_end",
    "permitted_methods",
    "permitted_tools",
    "prohibited",
    "stop_contact",
)


class ScopeInvalid(ValueError):
    pass


def generate_keypair() -> tuple[bytes, bytes]:
    """Returns (private_pem, public_pem)."""
    priv = Ed25519PrivateKey.generate()
    priv_pem = priv.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    pub_pem = priv.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return priv_pem, pub_pem


def _canonical(obj: Mapping[str, Any]) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sign_scope(scope: Mapping[str, Any], private_pem: bytes) -> dict[str, Any]:
    missing = [k for k in REQUIRED if k not in scope]
    if missing:
        raise ScopeInvalid(f"scope missing fields: {missing}")
    key = serialization.load_pem_private_key(private_pem, password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ScopeInvalid("private key is not ed25519")
    body = dict(scope)
    sig = key.sign(_canonical(body))
    return {"format": SCOPE_FORMAT, "scope": body, "signature": base64.b64encode(sig).decode("ascii")}


def _address(url: str) -> tuple[str, str, int | None, str, str]:
    p = urlsplit(url.strip())
    scheme = p.scheme.lower()
    return scheme, (p.hostname or "").lower(), p.port or {"https": 443, "http": 80}.get(scheme), p.path.rstrip("/"), p.query


@dataclass(frozen=True)
class Scope:
    engagement_id: str
    scope_version: int
    targets: tuple[str, ...]
    window_start: datetime
    window_end: datetime
    permitted_methods: frozenset[str]
    permitted_tools: frozenset[str]
    prohibited: tuple[str, ...]
    stop_contact: str
    raw: dict[str, Any] = field(default_factory=dict, compare=False, repr=False)

    def in_window(self, now: datetime | None = None) -> bool:
        now = now or datetime.now(timezone.utc)
        return self.window_start <= now <= self.window_end

    def covers_target(self, url: str) -> bool:
        """The whole address must match. On shared hosting the next path belongs to somebody else."""
        return any(_address(t) == _address(url) for t in self.targets)


def _parse_dt(s: str) -> datetime:
    dt = datetime.fromisoformat(s)
    if dt.tzinfo is None:
        raise ScopeInvalid("window timestamps must be timezone-aware")
    return dt.astimezone(timezone.utc)


def verify_scope(signed: Mapping[str, Any] | str | bytes, public_pem: bytes, *, now: datetime | None = None) -> Scope:
    """Verify signature, structure and window. Returns a Scope or raises ScopeInvalid."""
    if isinstance(signed, (str, bytes)):
        try:
            signed = json.loads(signed)
        except json.JSONDecodeError as e:
            raise ScopeInvalid(f"not JSON: {e}") from e
    if not isinstance(signed, Mapping) or signed.get("format") != SCOPE_FORMAT:
        raise ScopeInvalid("unrecognised scope format")
    body = signed.get("scope")
    sig_b64 = signed.get("signature")
    if not isinstance(body, Mapping) or not isinstance(sig_b64, str):
        raise ScopeInvalid("scope document malformed")
    pub = serialization.load_pem_public_key(public_pem)
    if not isinstance(pub, Ed25519PublicKey):
        raise ScopeInvalid("public key is not ed25519")
    try:
        pub.verify(base64.b64decode(sig_b64), _canonical(body))
    except (InvalidSignature, ValueError) as e:
        raise ScopeInvalid("signature verification failed") from e
    missing = [k for k in REQUIRED if k not in body]
    if missing:
        raise ScopeInvalid(f"scope missing fields: {missing}")
    scope = Scope(
        engagement_id=str(body["engagement_id"]),
        scope_version=int(body["scope_version"]),
        targets=tuple(str(t) for t in body["targets"]),
        window_start=_parse_dt(body["window_start"]),
        window_end=_parse_dt(body["window_end"]),
        permitted_methods=frozenset(body["permitted_methods"]),
        permitted_tools=frozenset(body["permitted_tools"]),
        prohibited=tuple(body["prohibited"]),
        stop_contact=str(body["stop_contact"]),
        raw=dict(body),
    )
    if not scope.targets:
        raise ScopeInvalid("scope has no targets")
    if not scope.in_window(now):
        raise ScopeInvalid(f"scope {scope.engagement_id} is outside its window")
    return scope
