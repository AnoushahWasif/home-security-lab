import re
from html.parser import HTMLParser

from helpers import make_session

from honeylab.html import render
from honeylab.report import build_report


class Tags(HTMLParser):
    """Every start tag and attribute, to check what the page could load or run."""

    def __init__(self) -> None:
        super().__init__()
        self.tags: list[tuple[str, dict]] = []

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))


def parse(page: str) -> list[tuple[str, dict]]:
    parser = Tags()
    parser.feed(page)
    return parser.tags


def test_page_is_complete_and_self_contained():
    page = render(build_report([make_session(["uname -a"])]))
    tags = parse(page)
    names = {t for t, _ in tags}
    assert page.startswith("<!doctype html>") and {"html", "head", "body", "main"} <= names
    assert "script" not in names and "link" not in names and "img" not in names
    assert not re.search(r"\bon\w+\s*=", page)  # no inline event handlers
    assert "@import" not in page and "url(" not in page
    for tag, attrs in tags:
        assert "src" not in attrs, tag


def test_headline_numbers():
    page = render(build_report([make_session(["uname"], logins=[("root", "root", True)])]))
    assert '<div class="value">1</div><div class="label">sessions that logged in</div>' in page


def test_empty_report_renders():
    assert "No sessions yet." in render(build_report([]))


def test_title_is_escaped():
    page = render(build_report([]), title="<b>x</b>")
    assert "<b>x</b>" not in page and "&lt;b&gt;x&lt;/b&gt;" in page
