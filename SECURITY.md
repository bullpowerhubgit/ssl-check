# Security Policy

## Supported Versions

The latest version on the `main` branch is actively maintained and receives
security fixes.

| Version | Supported |
| ------- | --------- |
| 1.0.x   | ✅        |

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues.**

Instead, use GitHub's **private vulnerability reporting**:

1. Open the repository's **Security** tab.
2. Click **Report a vulnerability**.
3. Describe the issue, affected version, and steps to reproduce.

You will receive an acknowledgement within **72 hours**, and a fix or mitigation
plan as soon as the report is triaged. Please allow a reasonable disclosure
window before any public discussion.

## Responsible Use

`ssl-check` is a **defensive, read-only** tool: it performs a standard TLS
handshake to read a certificate's validity — it does not exploit, modify, or
attack anything. Only run it against systems you own or are **authorized** to
test.

## Scope

In scope: the `ssl_check` package and its CLI.
Out of scope: third-party dependencies (report those upstream), and any misuse
of the tool against systems without authorization.
