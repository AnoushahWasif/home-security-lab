"""Fetch shipped Cowrie logs from the log bucket into a local folder.

Uses the AWS CLI (`aws s3 sync`) with your own profile: the honeypot can only write to
the bucket, and only you can read it. Only the cowrie/ prefix and .gz files are copied,
and nothing local is ever deleted, so a tampered bucket can't wipe what you already have.
"""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

# S3 bucket naming rules: 3-63 characters, lower-case letters, digits, dots and hyphens.
_BUCKET = re.compile(r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]")
_PROFILE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+=,@-]{0,63}")  # never starts with "-"


def sync_command(bucket: str, dest: Path, profile: str | None = None) -> list[str]:
    """The argument list for `aws s3 sync` (run without a shell)."""
    if not _BUCKET.fullmatch(bucket) or ".." in bucket:
        raise ValueError("not a valid S3 bucket name")
    if profile is not None and not _PROFILE.fullmatch(profile):
        raise ValueError("not a valid AWS profile name")
    command = [
        "aws", "s3", "sync", f"s3://{bucket}/cowrie/", str(dest / "cowrie"),
        "--exclude", "*", "--include", "*.gz", "--only-show-errors",
    ]  # fmt: skip
    if profile:
        command += ["--profile", profile]
    return command


def bucket_from_terraform(infra: Path = Path("infra")) -> str | None:
    """The log bucket's name from `terraform output`, or None if Terraform isn't
    installed, the stack isn't applied, or the output isn't a bucket name."""
    try:
        result = subprocess.run(
            ["terraform", f"-chdir={infra}", "output", "-raw", "log_bucket"],
            capture_output=True, text=True, timeout=60, check=False,
        )  # fmt: skip
    except (OSError, subprocess.TimeoutExpired):
        return None
    name = result.stdout.strip()
    return name if result.returncode == 0 and _BUCKET.fullmatch(name) else None
