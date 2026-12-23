# Changelog

The decisions behind each change are in [docs/decisions.md](docs/decisions.md) (D-numbers below).

## Unreleased

- **A quick start that runs end to end**: install, try a recorded case, then investigate a server: the collector is run with `bash` (it is not executable in git), its `webroot.tar` is extracted and passed to `--webroot` with `--error-log`, so the code checks run on a real case too. The lab can stand in for the compromised server: the same steps, reached with `docker compose exec` and `docker compose cp` instead of `ssh` and `scp`.
- **Attacks from a logged-in session that write no file** (D106): an address that logs in and then sends attack requests answered 2xx behind that login gets a timeline (the login, the attack run as one event, the session's other requests) and is listed as an IOC. No entry point is claimed, because an access log cannot show that such an attack worked. Benchmark v2 run 4: dev step recall 0.91 → 1.00, held-out unchanged at 2/4, no false accusation; 25 of 25 outside runs unchanged.
- **Logins posted to an admin area's front page** (`POST /admin/index.php`) are recognised (D106).
- **Related tools and a roadmap in the README** (D105): what three similar open-source tools work from, as their own READMEs state it, and what is not built yet.
- **Type checking in CI** (D105): `mypy` runs on the package with no findings; 29 were fixed, none of them a behaviour change. A new test damages real PHP sources and checks that the code analysis never raises.
- **Access-log parsing about 7% faster** (D105): one unpack per line instead of a lookup per field; no change in results.
- **A new look for the viewer and the report** (D103): the verdict in one sentence, then the chain of evidence from the entry point to the attacker's file, each step with its log line or hash and a line whose weight shows how strong its evidence is. One visual system for both pages, with an embedded Indonesian typeface (Plus Jakarta Sans, SIL OFL); still offline and self-contained.
- **The viewer is the one page to open** (D104): the root cause shows the decoded request with its attack syntax marked and the vulnerable line beside its fix; files, IOCs and evidence gaps link into the timeline; IOCs copy in one click; actions are a checklist; "Laporan lengkap" opens the full report in a new tab for printing. Monospace evidence is shown without font ligatures, so `--` and `->` read as logged.

## 0.1.0 — 2026-11-05

The first release.

### What it does

- **File-first reconstruction.** From an access log (nginx or Apache combined, plain or `.gz`), an optional error log and a webroot manifest made by `scripts/collect.sh`, it starts at each suspicious file, picks the most trustworthy write time (btime or ctime before mtime, with a timestomping check), finds the request that wrote it and walks back to the entry point. Scripts used and then deleted are found from the log alone (D85).
- **Detection rules** for SQL injection, path traversal, code and command injection, upload-folder scripts, web shells (request input reaching an exec call, known families by their markers, obfuscation), `.htaccess` handler abuse, defacement pages, online-gambling (judol) spam and search-engine cloaking. Every rule, what it does not prove and the false positives seen: [docs/rules.md](docs/rules.md).
- **Honest confidence.** Each claim cites a log line or a file hash. Evidence gaps, unreadable lines, timestamps that may be forged and logins whose method is not visible lower the confidence and are named. An accused file is labelled by how strongly the evidence says it is the attacker's, and a root cause is never surer than its file (D100).
- **Damaged evidence is said, not hidden.** Out-of-order, cut or mostly unreadable logs, and manifest files the webroot copy cannot give (deleted by an antivirus, locked, a different hash), are reported first when they matter (D96, D101).
- **Vulnerable code.** With the webroot content, it names the PHP line of an SQL injection and shows a prepared-statement fix (D83).
- **Report in Indonesian**, following a CSIRT incident-handling flow (summary, timeline with MITRE ATT&CK, root cause, affected files, IOCs, containment, eradication, recovery, lessons), as Markdown, HTML and JSON, plus an offline viewer (D97). Advice does not take the site down: needed files are restored, not deleted (D99).
- **Wazuh.** Evidence from the Wazuh indexer (web logs and FIM), an integration that starts an analysis on a FIM or web-attack alert, and write-back of the findings as Wazuh alerts ([docs/wazuh.md](docs/wazuh.md)).
- **Deterministic and offline.** No network and no LLM in the analysis; the same evidence gives the same bytes.

### How well it works

Measured against answer keys written before each first run; details in [docs/results.md](docs/results.md).

- Lab benchmark: 5 of 5 scenarios fully correct, through both the file and the Wazuh adapters.
- Benchmark v2 (12 scenarios on real applications attacked with real tools): development 6 of 8, held-out 2 of 4 fully correct; no false accusation.
- Outside cases (Ali Hadi web server and Linux server, BND 2016, BTLO Compromised WordPress, two public-sector servers with 7.6 M log lines): no false accusation remains; the first runs, before any fix, are reported next to the fixed ones.
- Judol spam: 34 of 35 real injected go.id pages found, none of 11 unseen news and research pages about judol flagged.

### Known limits

- Attacks that write nothing (reading files, stealing data) are listed as attack activity but not reconstructed.
- Access logs do not record POST bodies; a login with valid credentials looks like the owner's.
- The code check covers SQL injection in PHP only, within one file and function.
- Calibration of the confidence labels on unseen evidence is not measured yet; the held-out scenarios are kept for the next pre-registered run.
