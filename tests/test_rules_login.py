from helpers import make_session

from honeylab.attack import tag_session


def tags(session) -> dict[str, list[str]]:
    return {t.technique.id: [e.detail for e in t.evidence] for t in tag_session(session)}


# --- T1110.001 password guessing ---------------------------------------------------------


def test_one_user_several_passwords_is_guessing():
    s = make_session(logins=[("root", "123456", False), ("root", "admin", False)])
    assert tags(s)["T1110.001"] == ["root / 123456 (failed)", "root / admin (failed)"]


def test_the_accepted_guess_is_evidence_too():
    s = make_session(logins=[("root", "123456", False), ("root", "root", True)])
    assert tags(s)["T1110.001"][-1] == "root / root (accepted)"


def test_one_password_per_session_is_not_guessing():
    s = make_session(logins=[("root", "root", True)])
    assert "T1110.001" not in tags(s)


def test_same_password_repeated_is_not_guessing():
    s = make_session(logins=[("root", "admin", False), ("root", "admin", False)])
    assert "T1110.001" not in tags(s)


# --- T1110.003 password spraying ---------------------------------------------------------


def test_one_password_many_users_is_spraying():
    s = make_session(logins=[(u, "123456", False) for u in ("root", "admin", "ubuntu")])
    assert len(tags(s)["T1110.003"]) == 3
    assert "T1110.001" not in tags(s)


def test_two_users_is_not_yet_spraying():
    s = make_session(logins=[(u, "123456", False) for u in ("root", "admin")])
    assert "T1110.003" not in tags(s)


def test_guessing_and_spraying_can_both_hold():
    pairs = [("root", "123456"), ("admin", "123456"), ("pi", "123456"), ("root", "toor")]
    s = make_session(logins=[(u, p, False) for u, p in pairs])
    assert {"T1110.001", "T1110.003"} <= tags(s).keys()
