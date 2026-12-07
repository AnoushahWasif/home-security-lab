from pathlib import Path

import pytest

from honeylab.pull import sync_command


def test_sync_command():
    command = sync_command("honeylab-logs-2026abc", Path("data"))
    assert command[:5] == [
        "aws",
        "s3",
        "sync",
        "s3://honeylab-logs-2026abc/cowrie/",
        str(Path("data") / "cowrie"),
    ]
    assert command[5:9] == ["--exclude", "*", "--include", "*.gz"]
    assert "--delete" not in command and "--profile" not in command


def test_profile_is_passed():
    assert sync_command("honeylab-logs-x", Path("d"), "lab")[-2:] == ["--profile", "lab"]


@pytest.mark.parametrize(
    "bucket",
    ["", "ab", "Upper", "a" * 64, "bad_name", "-start", "end-", "a..b", "x; rm -rf /", "s3://x"],
)
def test_bad_bucket_names(bucket):
    with pytest.raises(ValueError):
        sync_command(bucket, Path("data"))


@pytest.mark.parametrize("profile", ["--endpoint-url=http://evil", "--endpoint-url", "-x", ""])
def test_bad_profile(profile):
    with pytest.raises(ValueError):
        sync_command("honeylab-logs-x", Path("d"), profile)


def fake_run(returncode=0, stdout="", raises=None):
    import subprocess

    def run(args, **kwargs):
        if raises:
            raise raises
        return subprocess.CompletedProcess(args, returncode, stdout, "")

    return run


@pytest.mark.parametrize(
    ("run", "expected"),
    [
        (fake_run(stdout="honeylab-logs-2026abc\n"), "honeylab-logs-2026abc"),
        (fake_run(returncode=1, stdout=""), None),  # not applied
        (fake_run(stdout="Warning: No outputs found\n"), None),
        (fake_run(raises=FileNotFoundError()), None),  # terraform not installed
    ],
)
def test_bucket_from_terraform(monkeypatch, run, expected):
    import subprocess

    from honeylab.pull import bucket_from_terraform

    monkeypatch.setattr(subprocess, "run", run)
    assert bucket_from_terraform() == expected


# --- honeylab pull -----------------------------------------------------------------------


def run_cli(*argv):
    import io

    from honeylab import cli

    out, err = io.StringIO(), io.StringIO()
    return cli.main(list(argv), out, err), out.getvalue(), err.getvalue()


def test_pull_runs_sync_and_counts_files(tmp_path, monkeypatch):
    import subprocess

    calls = []

    def run(args, **kwargs):
        calls.append(args)
        (tmp_path / "cowrie" / "daily").mkdir(parents=True, exist_ok=True)
        (tmp_path / "cowrie" / "daily" / "cowrie.json.2026-12-01.gz").write_bytes(b"")
        return subprocess.CompletedProcess(args, 0)

    monkeypatch.setattr(subprocess, "run", run)
    code, out, _ = run_cli("pull", "--bucket", "honeylab-logs-x", "--dest", str(tmp_path))
    assert code == 0 and "now holds 1 log files" in out
    assert calls[0][:4] == ["aws", "s3", "sync", "s3://honeylab-logs-x/cowrie/"]


def test_pull_without_a_bucket(monkeypatch):
    import honeylab.cli

    monkeypatch.setattr(honeylab.cli, "bucket_from_terraform", lambda: None)
    code, _, err = run_cli("pull")
    assert code == 2 and "Pass --bucket" in err


def test_pull_rejects_a_bad_bucket_before_running_anything(monkeypatch):
    import subprocess

    monkeypatch.setattr(subprocess, "run", lambda *a, **k: pytest.fail("must not run"))
    code, _, err = run_cli("pull", "--bucket", "x; rm -rf ~")
    assert code == 2 and "not a valid S3 bucket name" in err


def test_pull_reports_a_failed_sync(tmp_path, monkeypatch):
    import subprocess

    monkeypatch.setattr(subprocess, "run", lambda args, **k: subprocess.CompletedProcess(args, 255))
    code, _, err = run_cli("pull", "--bucket", "honeylab-logs-x", "--dest", str(tmp_path))
    assert code == 1 and "exit 255" in err


def test_pull_without_the_aws_cli(tmp_path, monkeypatch):
    import subprocess

    def missing(*a, **k):
        raise FileNotFoundError

    monkeypatch.setattr(subprocess, "run", missing)
    code, _, err = run_cli("pull", "--bucket", "honeylab-logs-x", "--dest", str(tmp_path))
    assert code == 2 and "AWS CLI" in err
