from dataclasses import replace

import pytest
from helpers import make_session
from test_incident import hostile_incidents

from honeylab.attack import Technique
from honeylab.events import parse_lines
from honeylab.incident import build_incidents, incident
from honeylab.redact import find_addresses
from honeylab.sample import synthetic_events
from honeylab.sessions import build_sessions
from honeylab.summarise import MAX_SUMMARY, TEMPLATE, problems, summarise


def test_template_on_the_hostile_fixture():
    text = summarise(hostile_incidents()[0]).text
    assert text.startswith("SSH session on 2026-11-30 at 10:00 UTC, 9s.")
    assert 'It tried 2 logins as "203.0.113[.]7", "root"; got in as "root".' in text
    assert 'It fetched or sent 1 file from "198.51.100[.]20", "2001[:]db8[:][:]7".' in text
    assert "1 download failed." in text and "It installed 1 SSH key" in text
    assert "T1098.004 Account Manipulation: SSH Authorized Keys" in text
    assert "with 3 other sessions." in text


def test_template_passes_its_own_checks_everywhere():
    sample = build_incidents(build_sessions(parse_lines(synthetic_events())))
    for inc in hostile_incidents() + sample:
        text = TEMPLATE.summarise(inc)
        assert problems(text, inc) == [], text
        assert find_addresses(text) == []


def test_quiet_session():
    inc = incident(make_session(), [])
    text = summarise(inc).text
    assert "never tried a login" in text and "ATT&CK" not in text and "campaign" not in text


def test_failed_logins_and_overflow():
    names = ["root", "admin", "pi", "test", "oracle"]
    inc = incident(make_session(logins=[(n, "x", False) for n in names]), [])
    assert 'as "root", "admin", "pi" and 2 more; none worked.' in summarise(inc).text


def test_partial_and_unknown_protocol():
    s = make_session()
    s.protocol = None
    text = summarise(incident(s, [])).text
    assert text.startswith("UNKNOWN PROTOCOL session") and "Only part of the session" in text


class Fixed:
    """A stand-in for a model: returns whatever it's given."""

    def __init__(self, text, name="local-model"):
        self.text, self.name = text, name

    def summarise(self, incident):
        if isinstance(self.text, Exception):
            raise self.text
        return self.text


def tagged():
    return replace(
        hostile_incidents()[0], techniques=(Technique("T1078", "Valid Accounts"),), files=()
    )


def test_a_good_summary_is_used():
    result = summarise(tagged(), Fixed("A bot logged in (T1078) and looked around."))
    assert (result.by, result.rejected) == ("local-model", ())
    assert result.text == "A bot logged in (T1078) and looked around."


@pytest.mark.parametrize(
    ("text", "reason"),
    [
        ("It came from 203.0.113.7.", "a live address"),
        ("Fetched from http://[2001:db8::7]/y", "a live address"),
        ("It used T1078 and T1059.004.", "techniques not in the incident: T1059.004"),
        ("It dropped " + "c" * 64, "a file hash not in the incident"),
        ("x" * (MAX_SUMMARY + 1), f"longer than {MAX_SUMMARY} characters"),
        ("ok\x1b[2J", "control or invisible characters"),
        ("ok\u202eevil", "control or invisible characters"),
        ("   ", "empty or not text"),
        (None, "empty or not text"),
        (RuntimeError("model crashed"), "failed: RuntimeError"),
    ],
)
def test_a_bad_summary_falls_back_to_the_template(text, reason):
    inc = tagged()
    result = summarise(inc, Fixed(text))
    assert reason in result.rejected
    assert result.by == "template" and result.text == TEMPLATE.summarise(inc)


def test_a_hash_that_is_in_the_incident_is_fine():
    inc = replace(tagged(), files=("a" * 64,))
    assert summarise(inc, Fixed("It fetched " + "A" * 64)).by == "local-model"


def test_summariser_name_is_made_safe():
    assert summarise(tagged(), Fixed("fine", name="m\x1b[31m")).by == "m\\x1b[31m"
