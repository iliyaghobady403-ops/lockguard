# Security Policy

## Supported versions

| Version | Supported |
|---------|-----------|
| 1.0.x   | ✅        |

## Reporting a vulnerability

Please **do not open a public issue** for security problems in lockguard itself.

Use GitHub's private vulnerability reporting (**Security → Report a vulnerability**) on this repository.
Include a description, reproduction steps and the affected version. You will get an acknowledgement
within 72 hours and a fix or mitigation plan within 14 days for confirmed issues.

## Scope

- lockguard works fully offline on your manifests and lockfiles; it never installs or executes packages.
- False negatives (a risky pattern the tool misses) are welcome as normal issues or pull requests with a fixture.
- Never include real credentials in reports or fixtures — use obviously fake values.
