"""The ATT&CK rules. Each returns the evidence it found; see honeylab.attack.

Login rules look at one session. Most bots try one password per connection, so guessing
spread over many connections from one source shows up when sessions are grouped
(campaigns, day 5), not here.
"""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Iterator

from honeylab.attack import Evidence, View, rule
from honeylab.sessions import Command
from honeylab.shell import SimpleCommand, commands_in

GUESSING_MIN_PASSWORDS = 2


def _login(attempt) -> Evidence:
    outcome = "accepted" if attempt.success else "failed"
    return Evidence(
        attempt.timestamp, "login", f"{attempt.username} / {attempt.password} ({outcome})"
    )


@rule("T1110.001", "Brute Force: Password Guessing")
def password_guessing(view: View) -> Iterator[Evidence]:
    """One username tried with several different passwords in the session."""
    by_user = defaultdict(list)
    for attempt in view.session.logins:
        by_user[attempt.username].append(attempt)
    for attempts in by_user.values():
        if len({a.password for a in attempts}) >= GUESSING_MIN_PASSWORDS:
            yield from map(_login, attempts)


SPRAYING_MIN_USERS = 3


@rule("T1110.003", "Brute Force: Password Spraying")
def password_spraying(view: View) -> Iterator[Evidence]:
    """One password tried against several different usernames in the session."""
    by_password = defaultdict(list)
    for attempt in view.session.logins:
        by_password[attempt.password].append(attempt)
    for attempts in by_password.values():
        if len({a.username for a in attempts}) >= SPRAYING_MIN_USERS:
            yield from map(_login, attempts)


@rule("T1078", "Valid Accounts")
def valid_accounts(view: View) -> Iterator[Evidence]:
    """A login was accepted and then used: at least one command after it. An accepted
    login with nothing after it is a scanner checking credentials, not use of them."""
    accepted = [a for a in view.session.logins if a.success]
    if not accepted:
        return
    first = min(accepted, key=lambda a: a.timestamp)
    after = [c for c in view.session.commands if c.timestamp >= first.timestamp]
    if after:
        yield _login(first)
        yield Evidence(after[0].timestamp, "command", after[0].input)


# --- command helpers ---------------------------------------------------------------------


def writes(cmd: SimpleCommand) -> list[str]:
    """Paths the command writes to: redirect targets, tee's files, the destination of cp,
    mv, install and ln, and files edited in place by sed -i."""
    paths = [target for op, target in cmd.redirects if op in (">", ">>")]
    files = [a for a in cmd.args if not a.startswith("-")]
    if cmd.name == "tee":
        paths += files
    elif cmd.name in ("cp", "mv", "install", "ln") and len(files) >= 2:
        paths.append(files[-1])
    elif cmd.name == "sed" and any(a.startswith("-i") or a == "--in-place" for a in cmd.args):
        paths += files[1:]  # the first non-option is the script
    return paths


def _command(line: Command) -> Evidence:
    return Evidence(line.timestamp, "command", line.input)


# --- command rules -----------------------------------------------------------------------

_DISCOVERY_PROGRAMS = {"uname", "lscpu", "nproc", "free", "uptime", "lspci", "dmidecode", "df"}
_DISCOVERY_FILES = (
    "/proc/cpuinfo",
    "/proc/meminfo",
    "/proc/version",
    "/etc/os-release",
    "/etc/issue",
)


@rule("T1082", "System Information Discovery")
def system_information_discovery(view: View) -> Iterator[Evidence]:
    """Asking what the machine is: CPU, memory, kernel, distribution. Bots do it to pick a
    binary for the architecture, or to judge whether the box is worth mining on."""
    for line, cmd in view.simple:
        reads_info = any(a.startswith(_DISCOVERY_FILES) for a in cmd.args) or any(
            t.startswith(_DISCOVERY_FILES) for op, t in cmd.redirects if op == "<"
        )
        if cmd.name in _DISCOVERY_PROGRAMS or reads_info:
            yield _command(line)


_FETCHERS = {"wget", "tftp", "ftpget", "scp", "sftp", "rsync"}
_CURL_SAVES = ("-o", "-O", "--output", "--remote-name")


@rule("T1105", "Ingress Tool Transfer")
def ingress_tool_transfer(view: View) -> Iterator[Evidence]:
    """Fetching a file onto the box. Cowrie's own download records count too, so a fetch
    hidden in a way the command parser misses is still caught when Cowrie performs it.
    curl counts only when it saves or feeds a shell: `curl ipinfo.io` is a lookup."""
    for line, cmd in view.simple:
        if (
            cmd.name in _FETCHERS
            and cmd.args
            or cmd.name == "curl"
            and (
                any(a.startswith(_CURL_SAVES) for a in cmd.args)
                or writes(cmd)
                or _piped_to_shell(line)
            )
        ):
            yield _command(line)
    for download in view.session.downloads:
        outcome = "failed" if download.failed else (download.shasum or "no hash")
        yield Evidence(download.timestamp, "download", f"{download.url or '?'} ({outcome})")


def _piped_to_shell(line: Command) -> bool:
    """`curl http://x/s | sh`: the line pipes into a shell."""
    names = [c.name for c in commands_in(line.input)]
    return any(n in ("sh", "bash", "ash", "dash") for n in names[1:])


@rule("T1098.004", "Account Manipulation: SSH Authorized Keys")
def ssh_authorized_keys(view: View) -> Iterator[Evidence]:
    """Writing to an authorized_keys file: the attacker's key gives them a way back in
    that survives a password change. Reading or listing it isn't tagged."""
    for line, cmd in view.simple:
        if any("authorized_keys" in path for path in writes(cmd)):
            yield _command(line)


_CRON_PATHS = ("/etc/crontab", "/etc/cron.", "/var/spool/cron")


@rule("T1053.003", "Scheduled Task/Job: Cron")
def cron(view: View) -> Iterator[Evidence]:
    """Installing a cron job so the malware restarts on its own. A bare `crontab` reads
    the new table from standard input (`echo job | crontab`), so it counts. `crontab -l`
    only lists jobs and isn't tagged; `crontab -r` removes them all and is (bots wipe
    rivals' jobs before adding their own)."""
    for line, cmd in view.simple:
        listing_only = cmd.name == "crontab" and "-l" in cmd.args
        if (cmd.name == "crontab" and not listing_only) or any(
            p.startswith(_CRON_PATHS) for p in writes(cmd)
        ):
            yield _command(line)


_RC_PATHS = ("/etc/rc.local", "/etc/rc.d/", "/etc/init.d/", "/etc/rc")


@rule("T1037.004", "Boot or Logon Initialization Scripts: RC Scripts")
def rc_scripts(view: View) -> Iterator[Evidence]:
    """Writing to rc.local or an init script so the malware starts at boot."""
    for line, cmd in view.simple:
        if any(p.startswith(_RC_PATHS) for p in writes(cmd)):
            yield _command(line)


_SHELL_CONFIGS = (".bashrc", ".bash_profile", ".profile", ".bash_login", ".zshrc", "/etc/profile")


@rule("T1546.004", "Event Triggered Execution: Unix Shell Configuration Modification")
def shell_config(view: View) -> Iterator[Evidence]:
    """Writing to a shell start-up file, so the malware runs on every login."""
    for line, cmd in view.simple:
        if any(p.endswith(_SHELL_CONFIGS) or "/etc/profile.d/" in p for p in writes(cmd)):
            yield _command(line)


_HISTORY_OFF = re.compile(r"\bHIST(?:FILE|SIZE|FILESIZE)=(?:/dev/null|0)\b")


@rule("T1070.003", "Indicator Removal: Clear Command History")
def clear_history(view: View) -> Iterator[Evidence]:
    """Wiping or switching off shell history so the session leaves no trace: `history -c`,
    `unset HISTFILE`, `HISTFILE=/dev/null` (also as `env` or `export`), deleting or
    emptying .bash_history, or pointing it at /dev/null."""
    for line, cmd in view.simple:
        history_file = [a for a in [*cmd.args, *writes(cmd)] if a.endswith("_history")]
        if (
            (cmd.name == "history" and "-c" in cmd.args)
            or (cmd.name == "unset" and "HISTFILE" in cmd.args)
            or (cmd.name in ("rm", "shred", "truncate") and history_file)
            or any(p.endswith("_history") for p in writes(cmd))
        ):
            yield _command(line)
    for line in view.session.commands:
        # Assignments are matched on the raw line: `env A=B` loses them when unwrapped.
        if _HISTORY_OFF.search(line.input):
            yield _command(line)


@rule("T1531", "Account Access Removal")
def account_access_removal(view: View) -> Iterator[Evidence]:
    """Changing a password so the owner (or a rival bot) is locked out: passwd, chpasswd,
    usermod -p. Listing users isn't tagged."""
    for line, cmd in view.simple:
        if (
            cmd.name in ("passwd", "chpasswd")
            and not set(cmd.args) & {"-S", "--status"}
            or (cmd.name == "usermod" and any(a in ("-p", "--password") for a in cmd.args))
        ):
            yield _command(line)


@rule("T1136.001", "Create Account: Local Account")
def create_local_account(view: View) -> Iterator[Evidence]:
    """Adding a user (often with uid 0) as a second way back in: useradd, adduser, or a
    line appended to /etc/passwd."""
    for line, cmd in view.simple:
        if (cmd.name in ("useradd", "adduser") and cmd.args) or any(
            p in ("/etc/passwd", "/etc/shadow") for p in writes(cmd)
        ):
            yield _command(line)


@rule("T1222.002", "File and Directory Permissions Modification: Linux and Mac")
def immutable_flags(view: View) -> Iterator[Evidence]:
    """chattr +i/-i: making their files undeletable, or unlocking files (.ssh, crontabs)
    to overwrite them. `lockr` is chattr renamed, used by the "mdrfckr" campaign. Plain
    `chmod +x` is not tagged: every download is made executable, so it adds nothing."""
    for line, cmd in view.simple:
        if cmd.name in ("chattr", "lockr") and any(a[:1] in "+-=" and len(a) > 1 for a in cmd.args):
            yield _command(line)


# Security tools bots switch off: Linux's own, and the cloud agents mining scripts target
# (Alibaba Cloud's aegis/aliyun, Tencent Cloud's YunJing/qcloud).
_SECURITY_TOOLS = (
    "apparmor",
    "selinux",
    "auditd",
    "aegis",
    "aliyun",
    "yunjing",
    "qcloud",
    "falcon",
)
_STOP = {"stop", "disable", "mask", "kill"}


def _security_tool(name: str) -> bool:
    return any(tool in name.lower() for tool in _SECURITY_TOOLS)


@rule("T1562.001", "Impair Defenses: Disable or Modify Tools")
def disable_security_tools(view: View) -> Iterator[Evidence]:
    """setenforce 0, or stopping, disabling or killing a security service or agent."""
    for line, cmd in view.simple:
        args = list(cmd.args)
        if (
            (cmd.name == "setenforce" and args[:1] == ["0"])
            or (cmd.name == "systemctl" and set(args) & _STOP and any(map(_security_tool, args)))
            or (
                cmd.name == "service"
                and len(args) >= 2
                and args[1] == "stop"
                and _security_tool(args[0])
            )
            or (cmd.name in ("kill", "pkill", "killall") and any(map(_security_tool, args)))
            or any(_security_tool(p) and "uninstall" in p.lower() for p in cmd.argv)
        ):
            yield _command(line)


_FIREWALLS = {"firewalld", "iptables", "ip6tables", "ufw", "nftables"}


@rule("T1562.004", "Impair Defenses: Disable or Modify System Firewall")
def disable_firewall(view: View) -> Iterator[Evidence]:
    """Flushing the firewall or setting it to accept everything, or stopping it."""
    for line, cmd in view.simple:
        args = list(cmd.args)
        if (
            (cmd.name in ("iptables", "ip6tables") and set(args) & {"-F", "--flush", "-X"})
            or (cmd.name in ("iptables", "ip6tables") and "-P" in args and "ACCEPT" in args)
            or (cmd.name == "ufw" and args[:1] == ["disable"])
            or (cmd.name == "nft" and args[:2] == ["flush", "ruleset"])
            or (cmd.name == "systemctl" and set(args) & _STOP and set(args) & _FIREWALLS)
            or (
                cmd.name == "service"
                and len(args) >= 2
                and args[0] in _FIREWALLS
                and args[1] == "stop"
            )
        ):
            yield _command(line)


# Miner program names, and substrings of mining-pool hosts. Lower-case; matched inside
# each word of the command, so `./xmrig-6.21` and `pool.supportxmr.com:443` both count.
_MINERS = (
    "xmrig",
    "xmr-stak",
    "minerd",
    "cpuminer",
    "ccminer",
    "nbminer",
    "t-rex",
    "phoenixminer",
    "kdevtmpfsi",  # the Kinsing campaign's miner
)
_POOLS = (
    "stratum+tcp://",
    "stratum+ssl://",
    "stratum2+tcp://",
    "supportxmr",
    "minexmr",
    "moneroocean",
    "nanopool",
    "2miners",
    "hashvault",
    "c3pool",
    "f2pool",
    "nicehash",
    "herominers",
)


_MINER_HANDLERS = {"kill", "pkill", "killall", "tar", "unzip", "chmod", "cp", "mv", "rm"}
_SEARCHES = {"grep", "egrep", "fgrep", "find", "locate", "which", "whereis"}


def _miner_in(word: str) -> bool:
    return any(m in word.lower() for m in _MINERS)


@rule("T1496", "Resource Hijacking")
def resource_hijacking(view: View) -> Iterator[Evidence]:
    """Cryptomining: running, fetching, unpacking or killing a known miner (bots kill
    rivals to free the CPU), or pointing anything at a mining pool, which also catches a
    renamed miner (`./sshd -o gulf.moneroocean.stream:10128`). A miner's name only counts
    where something is done with it: `echo xmrig` is just a word. Searches (`grep pool`)
    don't count either way."""
    for line, cmd in view.simple:
        if cmd.name in _SEARCHES:
            continue
        targets = [t for _, t in cmd.redirects]
        handled = (
            cmd.argv[0]
            if cmd.name not in _MINER_HANDLERS | _FETCHERS | {"curl"}
            else " ".join(cmd.args)
        )
        words = [w.lower() for w in (*cmd.argv, *targets)]
        if (
            _miner_in(handled)
            or any(map(_miner_in, targets))
            or any(p in w for w in words for p in _POOLS)
        ):
            yield _command(line)
    for download in view.session.downloads:
        if download.url and any(m in download.url.lower() for m in _MINERS):
            yield Evidence(download.timestamp, "download", download.url)
