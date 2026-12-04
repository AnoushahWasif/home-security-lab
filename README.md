# home-security-lab

An SSH honeypot in the cloud, and a pipeline that turns what attackers do there into tagged, explainable incidents.

Anything listening on port 22 of a public IP gets attacked within hours: password guessing, then scripts that add SSH keys, kill rival miners and download botnet malware. This project catches those sessions in a fake shell (Cowrie), and turns each one into an incident: what was tried, which MITRE ATT&CK techniques that matches, what was downloaded (hash only, never run), and whether it's part of a campaign seen before.

**Status:** in progress. The infrastructure is written and checked in CI (not deployed yet); the pipeline reads Cowrie logs into sessions and tags them with MITRE ATT&CK techniques by rule, each with its evidence.

## Planned

- Cowrie on a small AWS VM in its own VPC, with no admin port open (SSM only) and no way to send attacks back out
- A Python pipeline: sessions, commands, ATT&CK tags by rule, download hashes, campaigns by shared commands and keys
- Summaries from templates first; a local model later
- A dashboard of attack volume, top techniques and campaigns, with attacker IPs never published raw

## Quick start

```bash
uv sync
make lint test

# Summarise the sessions in Cowrie logs (plain or .gz, files or folders).
# Attacker IPs are never printed.
uv run honeylab sessions data/ --list

# One session in full, with each ATT&CK technique and the evidence behind it
uv run honeylab show a1b2c3 data/

# Downloaded files by hash, and sessions grouped into campaigns
uv run honeylab downloads data/
uv run honeylab campaigns data/
uv run honeylab campaigns data/ --id S-1a2b3c4d
```

## Architecture

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## License

MIT
