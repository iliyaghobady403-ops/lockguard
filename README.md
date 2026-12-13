<p align="center">
  <img src="assets/banner.svg" alt="lockguard — supply-chain review for dependency changes" width="100%">
</p>

<p align="center">
  <a href="https://github.com/iliyaghobady403-ops/lockguard/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/iliyaghobady403-ops/lockguard/actions/workflows/ci.yml/badge.svg"></a>
  <img alt="Python" src="https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white">
  <img alt="Dependencies" src="https://img.shields.io/badge/dependencies-zero-brightgreen">
  <img alt="Rules" src="https://img.shields.io/badge/rules-14-orange">
  <img alt="SARIF" src="https://img.shields.io/badge/SARIF-2.1.0-8A2BE2">
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-blue"></a>
</p>

<h3 align="center">Every dependency PR is a trust decision. lockguard reviews it in one second — offline.</h3>

**lockguard** is a zero-dependency supply-chain auditor for **npm, PyPI, Cargo and Go** manifests and lockfiles. Run it on a repo, or in **PR diff mode** (`--base origin/main`) so reviewers see *only the risks a pull request introduces*: typosquats, **known-hijacked releases** (event-stream, ua-parser-js, the 2025 chalk/debug compromise, nx "s1ngularity" …), install scripts, git/HTTP/tarball sources, plain-HTTP registries, missing integrity hashes, **dependency-confusion** index settings, copyleft/restrictive licenses and lockfile drift.

<p align="center"><img src="assets/demo.svg" alt="lockguard auditing a risky app" width="100%"></p>


Created by [@qyyur](https://t.me/qyyur).

## Why

Lockfile diffs are thousands of lines nobody reads. Attackers know it: one extra letter (`expresss`), one `postinstall: curl … | sh`, one `--extra-index-url`, one compromised patch release — and CI hands them your tokens. Vulnerability scanners only catch *known CVEs*; lockguard catches the **structural** red flags that precede them.

## Features

| | |
|---|---|
| 🧬 **Typosquat detection** | Damerau-Levenshtein + separator squashing + homoglyphs (`0/o`, `1/l`, `rn/m`) against the most-downloaded npm & PyPI packages, with a legit-near-miss allow-list |
| ☠️ **Hijacked releases** | Exact-version matches for publicly documented malicious releases (npm & PyPI) |
| 🪝 **Install scripts** | Dangerous root `preinstall/install/postinstall/prepare` (curl, wget, `node -e`, base64, `/dev/tcp` …) and dependencies with `hasInstallScript` (known native builders like esbuild/sharp downgraded to info) |
| 🌐 **Sources & transport** | git / GitHub shorthand / tarball URLs (SHA-pinned or not), `http://` registries, non-default registries, missing `integrity` / `checksum` |
| 🎭 **Dependency confusion** | `--extra-index-url`, `--trusted-host`, Poetry supplemental sources |
| ⚖️ **License conflicts** | AGPL / GPL / SSPL / BUSL / non-commercial in an MIT/Apache project (dev deps downgraded), SPDX `OR` expressions understood |
| 🔁 **Drift** | Missing lockfile, deps missing from the lockfile, `go.mod` without `go.sum`, `replace` directives, unpinned `*` / `latest` / `>=` ranges, deprecated packages |
| 🔀 **PR diff mode** | `--base REF` audits the merge base and reports **only new findings**, plus an added/changed/removed dependency table |
| 📤 **CI-native** | Terminal, JSON, Markdown PR comment, standalone HTML, SARIF 2.1.0 with `security-severity`, `--fail-on` gate, Action, pre-commit |

Parses `package.json`, `package-lock.json` (v1–v3), `npm-shrinkwrap.json`, `requirements*.txt`, `pyproject.toml` (PEP 621, Poetry, PEP 735), `Cargo.toml`, `Cargo.lock` and `go.mod` — on Python 3.10+ with a built-in TOML fallback.

## Quick start

~~~bash
pip install git+https://github.com/iliyaghobady403-ops/lockguard.git

lockguard                              # audit the whole repo
lockguard --base origin/main           # review only what this branch changes
lockguard -f html -o lockguard.html    # shareable report
lockguard --allow my-internal-pkg      # trust a name that looks like a typo
~~~

## GitHub Action (PR review)

~~~yaml
name: lockguard
on: [pull_request]
permissions:
  contents: read
  security-events: write
jobs:
  lockguard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: iliyaghobady403-ops/lockguard@v1.0.0
        with:
          fail-on: high          # base defaults to the PR's base commit
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: lockguard.sarif
~~~

## Rules

| ID | Rule | Typical severity |
|---|---|---|
| LG001 | lifecycle-script | critical (downloads/executes) · low |
| LG002 | dependency-install-script | medium · info for known native builds |
| LG003 | typosquat | high |
| LG004 | compromised-release | critical |
| LG005 | unpinned-version | medium / low |
| LG006 | non-registry-source | medium · low when SHA-pinned |
| LG007 | insecure-transport | high |
| LG008 | third-party-registry | low |
| LG009 | missing-integrity | medium |
| LG010 | dependency-confusion | high |
| LG011 | license-conflict | high · medium (weak copyleft or dev-only) |
| LG012 | lockfile-drift | medium |
| LG013 | go-replace | medium (local path) · low |
| LG014 | deprecated-package | low |

## CLI

~~~text
lockguard [PATH] [--base GIT_REF] [-f text|json|markdown|html|sarif] [-o FILE]
          [--fail-on critical|high|medium|low|info|never] [--allow PKG]... [--deep] [--list-rules]
~~~

`--deep` also typosquat-checks every transitive lockfile entry. Exit codes: `0` clean, `1` findings at/above `--fail-on`, `2` usage error.

## Design

- **Offline & read-only** — never installs, downloads or executes a package. Safe on untrusted PRs.
- **Zero dependencies** — pure standard library; nothing to supply-chain-attack in the auditor itself.
- **Low noise** — PR diff mode, dedupe, dev-dependency downgrades and an allow-list keep reviews focused.

## Contributing

New hijacked-release advisories, popular package names and ecosystems are very welcome — see [CONTRIBUTING.md](CONTRIBUTING.md).

## License

MIT © Abzarino Security — part of the [Abzarino Security Labs](https://github.com/iliyaghobady403-ops) toolset.

⭐ If lockguard stopped a bad dependency from landing, a star helps others find it.

## Creator

Created by [@qyyur](https://t.me/qyyur) · Telegram: https://t.me/qyyur
