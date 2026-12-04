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


def test_installed_key_from_an_authorized_keys_write():
    from helpers import make_session

    from honeylab.indicators import installed_keys

    material = fake_key()
    s = make_session([f'echo "ssh-ed25519 {material} mdrfckr" >> .ssh/authorized_keys'])
    (key,) = installed_keys(s)
    assert key.key_type == "ssh-ed25519" and key.comment == "mdrfckr"
    assert key.fingerprint == key_fingerprint("ssh-ed25519", material)


def test_keys_not_written_to_authorized_keys_are_ignored():
    from helpers import make_session

    from honeylab.indicators import installed_keys

    assert installed_keys(make_session([f"echo ssh-ed25519 {fake_key()} > /tmp/k"])) == []


def test_same_key_twice_is_one_indicator_and_junk_is_skipped():
    from helpers import make_session

    from honeylab.indicators import installed_keys

    good = f"echo ssh-ed25519 {fake_key()} x >> ~/.ssh/authorized_keys"
    junk = "echo ssh-ed25519 AAAAAAAAAAAAAAAAAAAAAAAAAAAA >> ~/.ssh/authorized_keys"
    assert len(installed_keys(make_session([good, good, junk]))) == 1


def test_indicators_collect_keys_and_file_hashes():
    from helpers import T0, make_session

    from honeylab.indicators import indicators
    from honeylab.sessions import Download, Upload

    s = make_session([f"echo ssh-ed25519 {fake_key()} >> ~/.ssh/authorized_keys"])
    s.downloads = [Download(T0, "http://x/a", "a" * 64), Download(T0, "http://x/b", None, True)]
    s.uploads = [Upload(T0, "b.sh", "b" * 64), Upload(T0, "a", "a" * 64)]
    found = indicators(s)
    assert len(found.keys) == 1
    assert found.file_hashes == {"a" * 64, "b" * 64}


def test_file_stats_across_sessions():
    from datetime import timedelta

    from helpers import T0, make_session

    from honeylab.indicators import file_stats
    from honeylab.sessions import Download

    a, b, c = make_session(), make_session(), make_session()
    b.id, c.id, c.src_ip = "b" * 12, "c" * 12, "198.51.100.1"
    a.downloads = [Download(T0, "http://198.51.100.20/x86", "a" * 64)]
    b.downloads = [Download(T0 + timedelta(hours=1), "http://203.0.113.9:81/x86", "a" * 64)]
    c.downloads = [
        Download(T0, "http://h.example/y", "b" * 64),
        Download(T0, "http://z/q", None, True),
    ]
    top, other = file_stats([a, b, c])
    assert (top.shasum, top.sessions, top.sources, top.urls, top.hosts) == ("a" * 64, 2, 1, 2, 2)
    assert top.last_seen - top.first_seen == timedelta(hours=1)
    assert (other.sessions, other.sources, other.hosts) == (1, 1, 1)


def test_file_stats_survives_odd_urls():
    from helpers import T0, make_session

    from honeylab.indicators import file_stats
    from honeylab.sessions import Download

    s = make_session()
    s.downloads = [
        Download(T0, "not a url", "a" * 64),
        Download(T0, None, "a" * 64),
        Download(T0, "http://[::1/x", "a" * 64),
    ]
    (only,) = file_stats([s])
    assert (only.urls, only.hosts) == (2, 0)
