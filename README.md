# ssl-check

[![CI](https://github.com/bullpowerhubgit/ssl-check/actions/workflows/ci.yml/badge.svg)](https://github.com/bullpowerhubgit/ssl-check/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/)

> **EN:** A small, pipe-friendly CLI that checks the TLS/SSL certificate of one or
> more domains and reports the **remaining days of validity** — with clean exit
> codes and JSONL output for automation.
>
> **DE:** Ein kleines, pipe-fähiges CLI, das das TLS/SSL-Zertifikat einer oder
> mehrerer Domains prüft und die **verbleibenden Gültigkeitstage** farbig anzeigt —
> mit sauberen Exit-Codes und JSONL-Ausgabe für Automatisierung.

Farbcode: **grün** = OK · **gelb** = ≤ 30 Tage · **rot** = ≤ 7 Tage / abgelaufen /
ungültig · **magenta** = Verbindungsfehler.

---

## Features

- Liest auch **abgelaufene oder nicht vertrauenswürdige** Zertifikate aus (zweiter
  Handshake ohne Prüfung) → Restlaufzeit und Fehlergrund bleiben sichtbar.
- **Pipe-fähig:** JSONL auf `stdout`, farbiger Status auf `stderr`.
- **Saubere Exit-Codes** für Monitoring/CI (siehe unten).
- Mehrere Ziele, Ports, URLs und `stdin` gemischt.
- Keine echten Secrets im Code; Konfiguration über `.env` / Umgebungsvariablen.

## Installation

```bash
git clone https://github.com/bullpowerhubgit/ssl-check.git
cd ssl-check
./ssl-check example.com          # legt beim 1. Start automatisch .venv an + installiert alles
```

Oder als Python-Paket:

```bash
pip install -e .
ssl-check example.com
```

## Verwendung

```bash
./ssl-check github.com example.org:8443 https://mail.example.com/login
./ssl-check -w 60 -c 14 example.com              # eigene Schwellwerte (Warn/Kritisch)
cat domains.txt | ./ssl-check > report.jsonl     # Pipe → JSONL auf stdout
./ssl-check -f jsonl -q example.com | jq .days_remaining
./ssl-check --help
```

Terminal-Ausgabe (Beispiel):

```text
OK         github.com:443  58 Tage  (bis 2027-01-27, Sectigo Limited)
ABGELAUFEN expired.badssl.com:443  seit 4250 Tagen  (bis 2015-04-12, COMODO CA Limited)  ⚠ certificate has expired
UNGÜLTIG   self-signed.badssl.com:443  724 Tage  (bis 2028-11-23, BadSSL)  ⚠ self-signed certificate
FEHLER     nope.invalid:443  DNS-Auflösung fehlgeschlagen: …
```

## JSONL-Ausgabe

Ein JSON-Objekt pro Zeile auf `stdout`:

```json
{"target":"github.com","host":"github.com","port":443,"status":"ok","days_remaining":58,"not_before":"2026-10-29","not_after":"2027-01-27","subject":"CN=github.com","issuer":"Sectigo Limited","san":["github.com","www.github.com"],"serial":"0A1B…","verified":true,"verify_error":null,"error":null,"checked_at":"2026-11-30T12:00:00Z"}
```

Felder: `target, host, port, status (ok|warning|critical|expired|invalid|error),
days_remaining, not_before, not_after, subject, issuer, san[], serial, verified,
verify_error, error, checked_at`.

## Exit-Codes

| Code | Bedeutung |
|---|---|
| `0` | alle Zertifikate OK |
| `1` | mindestens eine Warnung (≤ `--warn` Tage) |
| `2` | kritisch: ≤ `--critical` Tage, abgelaufen oder ungültig |
| `3` | Verbindungs-/DNS-Fehler (nur wenn nichts Kritisches dabei ist) |
| `64` | Aufruffehler (falsche Argumente) |

## Konfiguration

Siehe [`.env.example`](.env.example): `SSL_CHECK_WARN_DAYS`, `SSL_CHECK_CRITICAL_DAYS`,
`SSL_CHECK_TIMEOUT`, `SSL_CHECK_CAFILE`, `NO_COLOR`. CLI-Optionen haben Vorrang.
`FORCE_COLOR=1` erzwingt Farben auch in Pipes.

## Tests

```bash
.venv/bin/pytest                         # offline: lokaler TLS-Server mit generierten Zertifikaten
.venv/bin/pytest -m live -o addopts=""   # zusätzlich gegen echte Domains (Internet nötig)
ruff check .                             # Linting
```

Die CI-Pipeline ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)) führt Lint
(`ruff`) und Tests (`pytest`, offline) auf Python 3.11 & 3.12 bei jedem Push aus.

## Sicherheit

`ssl-check` ist ein **defensives, nur-lesendes** Werkzeug (Standard-TLS-Handshake).
Sicherheitslücken bitte vertraulich melden — siehe [`SECURITY.md`](SECURITY.md).
Nur gegen autorisierte Ziele einsetzen.

## Lizenz

[MIT](LICENSE) © 2026 Rudolf Sarkany
