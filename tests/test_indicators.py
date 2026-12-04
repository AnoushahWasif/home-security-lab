import base64
import hashlib
import struct

import pytest

from honeylab.indicators import key_fingerprint


def fake_key(key_type: str = "ssh-ed25519", body: bytes = b"\x01" * 32) -> str:
    """Key material in the SSH wire format: length-prefixed type, then key data."""
    blob = (
        struct.pack(">I", len(key_type)) + key_type.encode() + struct.pack(">I", len(body)) + body
    )
    return base64.b64encode(blob).decode()


def test_fingerprint_matches_ssh_keygen_format():
    material = fake_key()
    expected = base64.b64encode(hashlib.sha256(base64.b64decode(material)).digest()).decode()
    assert key_fingerprint("ssh-ed25519", material) == "SHA256:" + expected.rstrip("=")


def test_known_real_key_fingerprint():
    # A real ed25519 public key: SHA256 digests are 32 bytes, 43 base64 characters unpadded.
    material = "AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
    assert key_fingerprint("ssh-ed25519", material).startswith("SHA256:")
    assert len(key_fingerprint("ssh-ed25519", material)) == 7 + 43


@pytest.mark.parametrize(
    ("key_type", "material"),
    [
        ("ssh-rsa", fake_key("ssh-ed25519")),  # type inside doesn't match
        ("ssh-ed25519", "not base64!"),
        ("ssh-ed25519", "AAAA"),
        ("ssh-ed25519", ""),
        ("ssh-ed25519", base64.b64encode(b"\xff\xff\xff\xff").decode()),  # huge length
    ],
)
def test_malformed_keys_have_no_fingerprint(key_type, material):
    assert key_fingerprint(key_type, material) is None
