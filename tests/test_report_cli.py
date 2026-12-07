import io
import json
from pathlib import Path

from test_no_addresses import folder  # noqa: F401  (pytest fixture: address-packed logs)

from honeylab import cli

FIXTURE = Path(__file__).parent / "fixtures" / "synthetic.jsonl"


def run(*argv: str) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    code = cli.main(list(argv), out, err)
    return code, out.getvalue(), err.getvalue()


def test_report_writes_html_and_json(tmp_path, monkeypatch):
    monkeypatch.delenv("HONEYLAB_ASN_TABLE", raising=False)
    monkeypatch.chdir(tmp_path)
    code, out, _ = run("report", str(FIXTURE), "-o", "site", "--title", "Test")
    assert code == 0 and "2 sessions, without networks (no table)" in out
    page = (tmp_path / "site" / "index.html").read_text(encoding="utf-8")
    data = json.loads((tmp_path / "site" / "report.json").read_text(encoding="utf-8"))
    assert "<title>Test</title>" in page and data["totals"]["sessions"] == 2
    assert not list((tmp_path / "site").glob("*.tmp"))


def test_report_with_a_table(folder):  # noqa: F811
    code, out, _ = run(
        "report",
        str(folder / "logs"),
        "-o",
        str(folder / "site"),
        "--table",
        str(folder / "ip2asn.tsv"),
    )
    assert code == 0 and "with networks and countries" in out
    assert "Where it came from" in (folder / "site" / "index.html").read_text(encoding="utf-8")


def test_report_refuses_to_write_a_leak(tmp_path, monkeypatch):
    import honeylab.cli

    monkeypatch.setattr(honeylab.cli, "render", lambda report, title: "<p>203.0.113.7</p>")
    code, out, err = run("report", str(FIXTURE), "-o", str(tmp_path / "site"))
    assert code == 3 and "refusing to write the report: 1 address(es) in index.html" in err
    assert "203.0.113.7" not in err + out
    assert not (tmp_path / "site").exists()


def test_top_must_be_positive(tmp_path, capsys):
    import pytest

    for bad in ("0", "-3", "x"):
        with pytest.raises(SystemExit) as exc:
            cli.main(["report", str(FIXTURE), "-o", str(tmp_path / "site"), "--top", bad])
        assert exc.value.code == 2
    assert not (tmp_path / "site").exists()
