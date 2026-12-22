# TowardsTrust CLI (`tt`)

Command-line interface for [TowardsTrust](https://towardstrust.io) — verify Anycast DNS and progressive `/prevent` + `/identity` integrations, inspect live visitor traffic and bot/CVE intelligence, manage workspace API tokens, and review request quota usage and billing history from your terminal or CI pipelines.

Built strictly on the Go standard library (`CGO_ENABLED=0`, zero external dependencies).

## Installation

### 1. Terminal Install Script (macOS & Linux — verifies SHA-256)

```sh
curl -fsSL https://raw.githubusercontent.com/towardstrust/cli/main/install.sh | sh
```

### 2. Build & Install with Go (`go 1.26+`)

```sh
go install github.com/towardstrust/cli/cmd/tt@latest
```

### 3. Build from Source

```sh
git clone https://github.com/towardstrust/cli.git
cd cli
make install
```

All release binaries are built reproducibly (`CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="-s -w -buildid= ..."`), so compiling from source at a release tag yields the exact checksum listed in `SHA256SUMS`.

## Authentication

Sign in with your TowardsTrust account via OAuth 2.1 + PKCE loopback flow:

```sh
tt login
tt whoami
```

`tt login` opens `https://towardstrust.io/en/console/cli-authorize` in your browser, completes a single-use PKCE `S256` handshake on `127.0.0.1:<port>/callback`, stores credentials in `~/.config/tt/config.json` (`0600`), and refreshes short-lived session tokens automatically.

### Multiple Profiles & Organizations

```sh
# List organizations and pin a default workspace for your profile:
tt orgs
tt orgs use 42

# Or target a specific organization per command / environment:
tt overview --org 42
TT_ORG=42 tt usage

# Manage multiple CLI profiles:
tt auth profiles
tt auth use staging
```

## Command Reference

### Domains & Traffic
- `tt domains [list | get <domain> | add <host> | verify <domain> | delete <domain>]` — Manage domains, print Anycast DNS records, and verify `/prevent` + `/identity` health
- `tt overview [<domain>] [--window 24h|7d|30d]` — Summarize human, bot, AI agent, browser posture, CVE probe, and ad-click traffic
- `tt health [--domain <host>] [--watch]` — Live `1s / 5s / 1m / 15m / 60m` edge throughput across your domains and PoPs
- `tt requests [<domain>] [--type identities|assessments|security] [--day YYYY-MM-DD] [--follow]` — Inspect or live-tail domain requests
- `tt requests get <domain> <requestId> [--type identity|assessment]` — Fetch full JSON record details for a request
- `tt status [--watch]` — Public TowardsTrust edge PoP availability (`/v1/status`)

### Workspace, Tokens & Billing
- `tt orgs [list | get [<id>] | use <id> | audit [<id>]]` — View organization details, team members, and audit trail
- `tt tokens [list | create <label> | revoke <tokenId>]` — Manage server-side workspace API tokens (`Owner`)
- `tt usage [--period YYYY-MM] [--granularity day|hour|month] [--domain <host>]` — Inspect monthly request quota consumption and credit balances (`Finance` / `Owner`)
- `tt billing [summary | invoices]` — View active subscription plan, payment method summary, and invoice history with amounts charged (`Finance` / `Owner`)

Every command supports `--json` (`-o json`) for scripting with `jq` and CI pipelines.

## License

[MIT](LICENSE)
