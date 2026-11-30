# ssl-check  (cli)

Prüft das SSL/TLS-Zertifikat einer oder mehrerer Domains und zeigt die verbleibenden
Gültigkeitstage farbig an: **grün** = OK, **gelb** = ≤ 30 Tage, **rot** = ≤ 7 Tage /
abgelaufen / ungültig, **magenta** = Verbindungsfehler.

## Start
```bash
./ssl-check example.com
```
(Beim ersten Aufruf wird automatisch `.venv` angelegt und alles installiert; `.env` wird geladen, falls vorhanden.)

## Beispiele
```bash
./ssl-check github.com example.org:8443 https://mail.example.com/login
./ssl-check -w 60 -c 14 example.com            # eigene Schwellwerte
cat domains.txt | ./ssl-check > report.jsonl   # Pipe → JSONL auf stdout, farbiger Status auf stderr
./ssl-check -f jsonl -q example.com | jq .days_remaining
./ssl-check --help
```

Ausgabe im Terminal:
```
OK         github.com:443  58 Tage  (bis 2027-01-27, Sectigo Limited)
ABGELAUFEN expired.badssl.com:443  seit 4250 Tagen  (bis 2015-04-12, COMODO CA Limited)  ⚠ certificate has expired
UNGÜLTIG   self-signed.badssl.com:443  724 Tage  (bis 2028-11-23, BadSSL)  ⚠ self-signed certificate
FEHLER     nope.invalid:443  DNS-Auflösung fehlgeschlagen: …
```

Auch abgelaufene oder nicht vertrauenswürdige Zertifikate werden ausgelesen (zweiter Handshake
ohne Prüfung), damit Restlaufzeit und Fehlergrund sichtbar sind.

## JSONL-Felder
`target, host, port, status (ok|warning|critical|expired|invalid|error), days_remaining,
not_before, not_after, subject, issuer, san[], serial, verified, verify_error, error, checked_at`

## Exit-Codes
| Code | Bedeutung |
|---|---|
| 0 | alle OK |
| 1 | mindestens eine Warnung |
| 2 | kritisch, abgelaufen oder ungültig |
| 3 | Verbindungs-/DNS-Fehler (nur wenn nichts Kritisches dabei ist) |
| 64 | Aufruffehler |

## Konfiguration
Siehe `.env.example` (`SSL_CHECK_WARN_DAYS`, `SSL_CHECK_CRITICAL_DAYS`, `SSL_CHECK_TIMEOUT`,
`SSL_CHECK_CAFILE`, `NO_COLOR`). CLI-Optionen haben Vorrang. `FORCE_COLOR=1` erzwingt Farben.

## Tests
```bash
.venv/bin/pytest                         # offline: lokaler TLS-Server mit generierten Zertifikaten
.venv/bin/pytest -m live -o addopts=""   # zusätzlich gegen echte Domains
```
