# ferrilint for Mattermost

Audit RPM spec files in-channel: permissions, scriptlets, hardening flags and packaging hygiene.

Server-only plugin (Go). No webapp bundle, no external services, no telemetry.

## Install

1. Download `com.simoesctt.ferrilint.tar.gz` from the GitHub release (or build it: `make bundle`).
2. In Mattermost: **System Console → Plugins → Plugin Management → Upload Plugin**
   (plugin uploads must be enabled), then **Enable**.
3. Configure under **System Console → Plugins → ferrilint**.
4. Add the `@ferrilint-bot` bot to any channel it should post in.

Requires Mattermost server 9.0+ (linux-amd64 / linux-arm64 bundles included).

## Commands

- `/ferrilint audit <spec text>` — audit pasted RPM spec text and post findings in-channel.
  Paste the spec after the command; a code fence is optional.
- `/ferrilint help` — usage.
- `/ferrilint version` — if an admin enabled it, run the configured ferrilint binary with
  `--version` (no shell, 5 second timeout) and show the output.

## What it checks

Missing identity fields (Name/Version/Summary/License), plain-HTTP sources,
network fetches during `%prep`, dangerous scriptlets (`curl | sh`, `rm -rf`,
`chmod 777`, `setenforce 0`, …), world-writable and setuid file modes in
`%files`, missing compiler-hardening flags, missing `%check`/`%changelog`,
and more. Each finding has a severity and line number; the report ends with a
0–100 hygiene score.

## Honest scope

This plugin audits **spec text** with a focused rule set. It is not the full
ferrilint product, which audits built RPM/CPIO/ELF artifacts. The full tool is
sold separately; this plugin is the in-chat first pass for packaging review.

## Original package

This plugin is the in-chat first pass. The original full product is
[ferrilint](https://github.com/SimoesCTT/ferrilint) — the Rust RPM/spec/CPIO/ELF
security auditor. Ready-to-use Linux build:
[Buy on Payhip](https://payhip.com/b/UzBgk).

## Build from source

```
make test     # go vet + unit tests
make bundle   # dist/com.simoesctt.ferrilint.tar.gz
```

## Licence

Source-Available Licence 1.0 (see LICENSE). Individual and organisational use
inside Mattermost is permitted; Linux distributions may not package or
redistribute it without prior written permission.

## Support

Issues: https://github.com/SimoesCTT/ferrilint-mattermost-plugin/issues · amexsimoes@gmail.com
