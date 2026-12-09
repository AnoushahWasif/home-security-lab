import dataclasses
import json

from helpers import T0, make_session
from test_no_addresses import SOURCES, events

from honeylab.events import parse_lines
from honeylab.incident import MAX_NAMES, Incident, build_incidents, incident
from honeylab.redact import find_addresses
from honeylab.sessions import Download, Upload, build_sessions


def hostile_incidents() -> list[Incident]:
    raw = [json.dumps(e) for n, src in enumerate(SOURCES) for e in events(f"{n + 1:012x}", src, n)]
    return build_incidents(build_sessions(parse_lines(raw)))


def test_there_is_no_field_for_the_source():
    names = {f.name for f in dataclasses.fields(Incident)}
    assert not {n for n in names if "ip" in n.split("_") or "src" in n or "source" in n}


def test_nothing_in_an_incident_is_a_live_address():
    found = hostile_incidents()
    assert len(found) == len(SOURCES)
    for inc in found:
        assert find_addresses(repr(inc)) == [], inc
        for src in SOURCES:
            assert src not in repr(inc)


def test_the_hostile_fixture_still_gives_facts():
    inc = hostile_incidents()[0]
    assert inc.login_tries == 2 and inc.accepted_as == "root"
    assert inc.usernames == ("203.0.113[.]7", "root")  # a source typed as a username: defanged
    assert inc.files == ("a" * 64,) and inc.failed_downloads == 1
    assert inc.hosts == ("198.51.100[.]20", "2001[:]db8[:][:]7")
    assert len(inc.keys) == 1 and inc.keys[0].startswith("SHA256:")
    assert {t.id for t in inc.techniques} >= {"T1078", "T1105", "T1098.004"}
    assert inc.campaign and inc.campaign_sessions == len(SOURCES)  # same file and key


def test_attacker_text_is_escaped_and_capped():
    s = make_session(logins=[("<b>\x1b[2J" + "x" * 100, "pw", True)])
    inc = incident(s, [])
    assert "\x1b" not in inc.accepted_as and len(inc.accepted_as) <= 41
    assert inc.accepted_as.startswith("<b>\\x1b[2J")  # escaped here, HTML-escaped on output


def test_usernames_most_tried_first_then_counted():
    names = ["root", "admin", "root", "pi", "test", "admin", "root"]
    inc = incident(make_session(logins=[(n, "x", False) for n in names]), [])
    assert inc.usernames == ("root", "admin", "pi")[:MAX_NAMES]
    assert inc.other_usernames == 1 and inc.accepted_as is None


def test_quiet_session():
    inc = incident(make_session(), [])
    assert (inc.login_tries, inc.commands, inc.usernames, inc.hosts) == (0, 0, (), ())
    assert inc.campaign is None and inc.campaign_sessions == 0 and inc.techniques == ()


def test_files_once_each_uploads_included_bad_urls_skipped():
    s = make_session()
    s.downloads = [
        Download(T0, "http://198.51.100.20/x", "a" * 64),
        Download(T0, "http://198.51.100.20/x", "a" * 64),
        Download(T0, "http://[::1/broken", None, failed=True),
        Download(T0, None, None, failed=True),
    ]
    s.uploads = [Upload(T0, "up.sh", "b" * 64)]
    inc = incident(s, [])
    assert inc.files == ("a" * 64, "b" * 64)
    assert inc.failed_downloads == 2 and inc.hosts == ("198.51.100[.]20",)
