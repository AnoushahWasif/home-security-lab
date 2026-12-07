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
