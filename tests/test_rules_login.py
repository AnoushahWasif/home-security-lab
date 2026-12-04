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
