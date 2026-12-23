<p align="center">
  <a href="https://towardstrust.io" target="_blank" rel="noopener noreferrer">
    <img width="64" src="assets/logo.svg" alt="TowardsTrust logo">
  </a>
</p>
<h1 align="center">
  TowardsTrust CLI
</h1>
<h3 align="center">
  Bring your TowardsTrust workspace into your terminal and CI
</h3>
<p align="center">
  Verify Anycast DNS, audit progressive <code>/prevent</code> and <code>/identity</code> traffic, and manage API tokens.<br/>
  Built strictly on the Go standard library (<code>CGO_ENABLED=0</code>, zero external dependencies).
</p>

## Overview

The TowardsTrust CLI (`tt`) connects your terminal and CI/CD pipelines to your
[TowardsTrust](https://towardstrust.io) organization. Add domains and verify
Anycast DNS health, inspect live visitor traffic across human, bot, AI agent,
browser posture, CVE probe, and advertising channels, manage server-side API
tokens, and review monthly request quota usage and billing history.

Every command supports structured `--json` (`-o json`) output for scripting with
`jq` and automated deployment checks. All release binaries are built reproducibly
with zero third-party Go dependencies, so compiling from source at any release
tag yields the exact checksum published in `SHA256SUMS`.

## Quick start

### 1. Install the CLI

Install the latest release binary on macOS or Linux (verifies SHA-256 against
`SHA256SUMS`):

```sh
curl -fsSL https://raw.githubusercontent.com/towardstrust/cli/main/install.sh | sh
```

Or build and install directly with Go (`go 1.26+`):

```sh
go install github.com/towardstrust/cli/cmd/tt@latest
```

You can also clone and build from source:

```sh
git clone https://github.com/towardstrust/cli.git
cd cli
make install
```

### 2. Connect your TowardsTrust account

Sign in with your TowardsTrust account via OAuth 2.1 + PKCE (`S256`):

```sh
tt login
tt whoami
```

`tt login` opens `https://towardstrust.io/en/console/cli-authorize` in your
browser, completes a single-use PKCE loopback exchange on
`127.0.0.1:<port>/callback`, stores credentials in `~/.config/tt/config.json`
(`0600`), and refreshes short-lived session tokens automatically.

For headless environments or CI pipelines, pass a token over standard input or
`TT_TOKEN` so secrets never appear in process arguments:

```sh
printf '%s\n' "$TT_TOKEN" | tt login --profile ci --token-stdin
```

### 3. Try it out

Check your configured domains, integration health, and 7-day traffic summary:

```sh
tt domains
tt domains verify token.example.com
tt overview --window 7d
```

You can also live-tail traffic, pin a default organization, or switch between
profiles:

```sh
# Watch rolling 1s / 5s / 1m / 15m / 60m edge throughput or tail live requests:
tt health --watch
tt requests token.example.com --follow

# Pin a default organization or target one per command:
tt orgs
tt orgs use 42
TT_ORG=42 tt usage

# Manage multiple CLI profiles:
tt auth profiles
tt auth use staging
```

## Command reference

### Authentication & profiles

- `tt login [--profile <name>] [--no-browser] [--token-stdin]` — Authenticate via browser OAuth 2.1 PKCE or store a token from stdin
- `tt logout [--profile <name>] [--all]` — Remove stored credentials for a profile
- `tt whoami` — Display your authenticated account, token expiry, and organization memberships
- `tt auth [login | logout | status | profiles | use <profile>]` — Manage CLI profiles and session state

### Domains & traffic

- `tt domains [list | get <domain> | add <host> | verify <domain> | delete <domain>]` — Manage domains, print Anycast DNS records, and verify `/prevent` + `/identity` health
- `tt overview [<domain>] [--window 24h|7d|30d]` — Summarize human, AI agent, bot, automation, browser posture, CVE probe, and ad-click traffic
- `tt health [--domain <host>] [--watch]` — Live `1s / 5s / 1m / 15m / 60m` edge throughput across your domains and PoPs
- `tt requests [<domain>] [--type identities|assessments|security] [--day YYYY-MM-DD] [--follow]` — Inspect or live-tail domain requests
- `tt requests get <domain> <requestId> [--type identity|assessment]` — Fetch full JSON record details for a request
- `tt status [--watch]` — Public TowardsTrust edge PoP availability (`/v1/status`)

### Workspace, tokens & billing

- `tt orgs [list | get [<id>] | use <id> | audit [<id>]]` — View organization details, team members, and immutable audit logs
- `tt tokens [list | create <label> | revoke <tokenId>]` — Manage server-side workspace API tokens (`Owner`)
- `tt usage [--period YYYY-MM] [--granularity day|hour|month] [--domain <host>]` — Inspect monthly request quota consumption and credit balances (`Finance` / `Owner`)
- `tt billing [summary | invoices]` — View active subscription plan, payment method summary, and invoice history (`Finance` / `Owner`)

## Troubleshooting

### Signing in from a remote SSH session or container

Run `tt login --no-browser` and forward the printed `127.0.0.1:<port>` loopback
port over SSH, or authenticate locally and pipe credentials on the remote host
with `tt login --token-stdin` / `TT_TOKEN`.

### Commands ask for `--org <id>`

When your account belongs to more than one TowardsTrust organization, pin a
default workspace for your active profile with `tt orgs use <id>`, or pass
`--org <id>` / `TT_ORG=<id>` per invocation.

### Destructive actions ask for a 6-letter verification code

High-impact mutations such as `tt domains delete` require a recent 15-minute
step-up verification window. In interactive terminals, `tt` automatically emails
a 6-letter code and retries once confirmed. For endpoint and integration
details, see the [TowardsTrust documentation](https://towardstrust.io/en/docs).

## License

[MIT](LICENSE)
