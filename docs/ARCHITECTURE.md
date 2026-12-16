# RepoSentry Architecture

RepoSentry separates ingestion safety, static analysis, risk correlation, policy gating, and historical diffing into isolated layers communicating through one unified `Finding` schema.

## Pipeline Stages

1. **Safe Ingestion (`backend/app/ingestion/`)**
   - `zip_guard.py`: Validates compressed size (`10 MB`), ZIP structure (`INVALID_ZIP`), non-empty content (`ZIP_EMPTY`), path traversal (`..`, absolute paths, null bytes), symlinks (`ZIP_SYMLINK_REJECTED` by default; `skip_symlinks=true` logs skipped entries), file count (`500`), per-file byte limit (`1 MB`), and total extracted cap (`25 MB`). Extracts inside a temporary directory cleaned up on context exit.
   - `file_classifier.py`: Classifies files into `PRODUCTION`, `TEST`, `DOCS`, `DEPLOYMENT`, or `CI` contexts and filters binary content.

2. **Unified Scanners (`backend/app/scanners/`)**
   - Every scanner implements `BaseScanner.scan(files, start_counter)` and outputs normalized `Finding` objects with `rule_id`, `module`, `file`, `line`, `context`, `severity`, `confidence`, `detection_basis`, masked `evidence`, `remediation`, and `match_key`.
   - `secret_scanner.py`: Detects prefixed tokens, PEM headers, inline DB URIs, high-entropy assignments, and `.env` / key files.
   - `code_scanner.py`: Uses Python `ast.parse()` (tracking imported aliases, tainted SQL strings, and `autoescape`) plus JS/TS static rules gated on imports (`child_process`) and context.
   - `config_scanner.py`: Audits `Dockerfile`, `docker-compose.yml`, debug flags, CORS wildcards, missing HTTP headers, and GitHub Actions YAML.
   - `dependency_scanner.py`: Parses `requirements.txt`, `package.json`, and transitive `package-lock.json` against `backend/data/advisories.json` using PEP 440 / SemVer matching.

3. **Decision & Remediation Engine (`backend/app/engine/`)**
   - `ignore_rules.py`: Loads optional `.reposentryignore` rules (`glob` or `rule:RULE_ID[:glob]`) and counts suppressions transparently (`suppressed_count`).
   - `correlator.py`: Produces cross-layer `CORR-001`..`CORR-003` attack chains from active findings.
   - `policy_engine.py`: Applies YAML policies (`strict_prod`, `staging_review`, or custom JSON overrides) to downgrade test/doc noise and decide `PASS`, `WARNING`, or `BLOCKED` with per-finding `policy_reason`.
   - `remediation.py`: Attaches language-aware `suggested_fix_diff` patches and ranks up to 3 high-impact actions in `Fastest Path to PASS`.
   - `verifier.py`: Matches findings across baseline and remediated scans via `match_key` (surviving line-number shifts) into `Resolved`, `Remaining`, and `Newly Introduced`.

4. **Storage (`backend/app/storage/sqlite_store.py`)**
   - Persists scans, findings, correlations, and verification diffs in SQLite (`DB_PATH`, defaulting to `/tmp/reposentry.db` when `VERCEL` or `REPOSENTRY_DB_PATH` is set) with non-destructive `PRAGMA table_info` schema migrations.

## HTTP API Reference

| Method & Path | Purpose |
|---|---|
| `GET /api/health` | Service status, loaded advisory count, and policy presets |
| `GET /api/policies` | List configured policy presets (`strict_prod`, `staging_review`) |
| `GET /api/samples` | List built-in offline demonstration repositories |
| `POST /api/scans` | Run a scan on an uploaded `.zip` (`file`, optional `skip_symlinks`, `custom_policy_json`) or built-in `sample_id` |
| `GET /api/scans` | List recent scan summaries from SQLite |
| `GET /api/scans/{scan_id}` | Fetch full scan result, findings, correlations, and telemetry |
| `POST /api/scans/{scan_id}/evaluate` | Re-evaluate an existing scan under custom `PolicyConfig` thresholds |
| `GET /api/scans/{scan_id}/report?format=markdown\|json` | Download Markdown or JSON audit report |
| `POST /api/scans/{baseline_scan_id}/verify` | Scan corrected `.zip` or `sample_id` and compute remediation diff |
| `POST /api/verify/compare` | Compare any two historical `scan_id`s from SQLite |
