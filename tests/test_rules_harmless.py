"""Sessions that must get no command tags. Every rule change runs against these, so a rule
that grows too broad fails here before it inflates the report."""

import pytest
from helpers import make_session, tags

HARMLESS = [
    # Looking around without changing anything.
    ["ls -la", "cd /tmp", "pwd", "exit"],
    ["cat /etc/passwd", "ps aux", "w", "id"],
    ["echo ok", "echo -e '\x6f\x6b'", "history"],
    ["ifconfig", "netstat -an", "cat /proc/net/route"],
    # Reading the files persistence rules watch, without writing them.
    ["cat ~/.ssh/authorized_keys", "crontab -l", "cat /etc/rc.local", "cat ~/.bashrc"],
    # Security and firewall status checks.
    ["getenforce", "iptables -L -n", "ufw status", "systemctl status auditd"],
    # Making a file executable, and lookups that fetch nothing.
    ["chmod +x /tmp/x", "curl ipinfo.io", "lsattr ~/.ssh"],
    # Words that look like rule triggers inside other text.
    ["echo uname wget xmrig authorized_keys", "grep HISTFILE ~/.bashrc"],
]


@pytest.mark.parametrize("commands", HARMLESS, ids=lambda c: c[0])
def test_harmless_sessions_get_no_command_tags(commands):
    assert tags(make_session(commands)) == {}
