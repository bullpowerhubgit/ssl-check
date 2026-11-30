# PLAN.md  (Typ: cli)

## Idee
Python-CLI-Tool, das für eine oder mehrere Domains das SSL/TLS-Zertifikat prüft und die
verbleibenden Gültigkeitstage farbig ausgibt.

## Stack
Python 3.11+ · Click · cryptography (DER-Parsing auch bei ungültigen Zertifikaten) · pytest

## Komponenten (Schichten)
| Modul | Aufgabe |
|---|---|
| `ssl_check/target.py`   | Eingabe normalisieren: `example.com`, `example.com:8443`, `https://example.com/pfad`, IPv6 `[::1]:443` → `Target(host, port)` |
| `ssl_check/fetcher.py`  | TLS-Handshake mit SNI. Erst mit Verifikation; schlägt sie fehl, zweiter Versuch ohne Verifikation, um das Zertifikat trotzdem auszulesen (`verified=false`, `verify_error`) |
| `ssl_check/model.py`    | `CertInfo`, `CheckResult`, `Status` (ok/warning/critical/expired/invalid/error), Klassifizierung nach Schwellwerten |
| `ssl_check/checker.py`  | Orchestrierung: Target → Fetch → Klassifizierung; Netzwerkfehler → `Status.ERROR` |
| `ssl_check/render.py`   | Ausgabe: farbige Textzeile (grün/gelb/rot) oder JSONL |
| `ssl_check/cli.py`      | Click-CLI, Exit-Codes, stdin-Eingabe, Env-Variablen |

## Datenmodell (JSONL, eine Zeile pro Domain)
`target, host, port, status, days_remaining, not_before, not_after, subject, issuer, san[], serial, verified, verify_error, error, checked_at`

## Verhalten
- Domains als Argumente oder zeilenweise über stdin (`-` oder Pipe).
- `--format text|jsonl` (Default: `text` wenn stdout ein Terminal ist, sonst `jsonl`).
- Farben: grün > warn-Tage, gelb ≤ warn, rot ≤ critical / abgelaufen / ungültig. `--no-color`, `NO_COLOR` respektiert.
- Statusmeldungen/Fehler auf stderr, Daten auf stdout.
- Schwellwerte `--warn` (30), `--critical` (7), `--timeout` (10 s); auch per Env `SSL_CHECK_WARN_DAYS`, `SSL_CHECK_CRITICAL_DAYS`, `SSL_CHECK_TIMEOUT`.
- Exit-Codes (Nagios-artig, schlechtester Einzelwert): 0 OK · 1 WARNING · 2 CRITICAL (inkl. abgelaufen/ungültig) · 3 UNKNOWN (Verbindungsfehler) · 64 Aufruffehler.

## Meilensteine
1. MVP: eine Domain, Tage farbig, Exit-Code. ✔
2. v1: mehrere Domains, stdin, JSONL, ungültige Zertifikate auslesen, Env-Konfiguration. ✔

## Tests
- Unit: Target-Parsing, Klassifizierung, Rendering, Exit-Code-Aggregation, CLI (gemockter Checker).
- Integration (offline): lokaler TLS-Server mit zur Laufzeit erzeugtem CA- + Server-Zertifikat
  (gültig, bald ablaufend, abgelaufen, selbstsigniert/unbekannte CA) → echter Handshake.
- Optional live (`pytest -m live`): echte Domain.
