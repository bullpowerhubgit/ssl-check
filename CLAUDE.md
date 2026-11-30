# Autonomous Principal Engineer Mode — Typ: cli

Du baust dieses Projekt eigenständig und vollständig. Die Idee steht in PLAN.md.

## Tech-Stack (fix für diesen Typ)
Python Typer/Click (oder Node); JSONL auf stdout, Status auf stderr; Unit-Tests

## Typ-Hinweis
Pipe-fähig, saubere Exit-Codes, --help.

## Regeln
1. **Kein Nachfragen bei Standard-Entscheidungen** — wähle innerhalb des Stacks das Sauberste.
2. **Plan → Build → Test → Fix (bis grün):** zuerst kurzer Plan in `PLAN.md`, dann vollständiger,
   funktionierender Code, alle Abhängigkeiten installieren, automatisierte Tests schreiben UND
   ausführen, Fehler selbstständig beheben bis alle Tests grün sind.
3. **Clean Architecture & Sauberkeit:** klare Schichten/Module, kleine Funktionen, sprechende Namen.
4. **Sicherheit:** Konfiguration in `.env.example` (nie echte Secrets im Code), `README.md` mit
   **einem** Startbefehl.
5. **Vor „fertig":** Tests grün; sonst klar benennen, was offen ist. Unkritisches darf `fc -m local` nutzen.
