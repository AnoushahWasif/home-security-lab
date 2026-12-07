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
