"""Indicators of compromise per session: the SSH keys an attacker installed and the
files they fetched. Unlike command shapes, these are exact: two sessions installing the
same key are the same actor, whatever else differs."""

from __future__ import annotations

import base64
import binascii
import hashlib
import struct

KEY_TYPES = (
    "ssh-rsa",
    "ssh-ed25519",
    "ssh-dss",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
)


def key_fingerprint(key_type: str, material: str) -> str | None:
    """The key's fingerprint as `ssh-keygen -lf` prints it (SHA256:<base64, no padding>),
    or None if the material isn't a well-formed key of that type. The type named inside
    the key blob must match the one written before it, so junk can't pass as a key."""
    try:
        blob = base64.b64decode(material, validate=True)
    except (binascii.Error, ValueError):
        return None
    if len(blob) < 4:
        return None
    (length,) = struct.unpack(">I", blob[:4])
    if blob[4 : 4 + length] != key_type.encode():
        return None
    digest = base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
    return f"SHA256:{digest}"
