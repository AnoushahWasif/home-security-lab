from pathlib import Path

from honeylab.events import parse_lines
from honeylab.redact import find_addresses
from honeylab.sample import SAMPLE_PATH, sample_page, synthetic_events
from honeylab.sessions import build_sessions

ROOT = Path(__file__).parent.parent


def test_synthetic_logs_parse_cleanly_and_use_documentation_ranges():
    import ipaddress

    lines = synthetic_events()
    sessions = build_sessions(parse_lines(lines))
    assert len(sessions) == 160
    documentation = [
        ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
    ]
    for s in sessions:
        assert any(ipaddress.ip_address(s.src_ip) in net for net in documentation)


def test_synthetic_logs_are_deterministic():
    assert synthetic_events() == synthetic_events()


def test_committed_sample_matches_the_code():
    """If this fails, run `make sample` and commit docs/sample-report.html."""
    committed = (ROOT / SAMPLE_PATH).read_text(encoding="utf-8")
    assert committed == sample_page()


def test_sample_passes_the_guard():
    assert find_addresses(sample_page()) == []
