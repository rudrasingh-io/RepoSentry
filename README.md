<div align="center">

# RepoSentry

**Deterministic Pre-Deployment Release Readiness Gate (`PASS` / `WARNING` / `BLOCKED`)**

*Audit source code, secrets, deployment/CI configs, and transitive dependencies into one evidence-backed ship decision—without executing uploaded code or leaking secrets to external APIs.*

[**Live Demo**](https://reposentry-psi.vercel.app) · [Engineering Journey & Trade-offs](docs/ENGINEERING_JOURNEY.md) · [Architecture](docs/ARCHITECTURE.md) · [Security Rules](docs/SECURITY_RULES.md) · [Quick Start](#quick-start) · [Deployment](#deployment)

**Key Proof:** `29` Pytest + `2` Vitest tests · Zero code execution · Fail-closed ZIP sandbox · MIT License

</div>

---

## Why RepoSentry?

Traditional SAST tools either look at only one layer (missing `Dockerfile`, CI workflow, and secret risks) or flood teams with hundreds of raw warnings without telling them whether a build is actually safe to ship.

RepoSentry acts as an automated **Release Readiness Gate** tailored for pre-deployment triage:

1. **Correlates Across Four Security Layers** — Secrets, Python AST + JS/TS Source Code, Deployment/CI Configurations, and Dependencies (`requirements.txt`, `package.json`, `package-lock.json`).
2. **Evaluates Configurable Policies** — Ships with `strict_prod` and `staging_review` presets plus a live **Policy Studio** simulator that explains the exact rule behind every `PASS`, `WARNING`, or `BLOCKED` verdict.
3. **Prioritizes Fixes (`Fastest Path to PASS`)** — Groups noisy transitive alerts, traces compound attack chains (`CORR-001`..`CORR-003`), and provides language-aware **Suggested Fix Diffs**.
4. **Proves Remediation** — Upload a patched archive in **Before-and-After Verification** to diff **Resolved**, **Remaining**, and **Newly Introduced** findings even when line numbers shift.

---

## Visual Walkthrough

> Deep dive into tradeoffs, benchmark lessons, and verification steps: **[Engineering Journey & Case Study](docs/ENGINEERING_JOURNEY.md)**

| Gate Launcher & Sample Benchmarks | `BLOCKED` Verdict & Cross-Layer Graph |
|---|---|
| ![RepoSentry Launcher](docs/assets/00_new_scan_launcher.png) | ![Overview Blocked](docs/assets/01_overview_blocked.png) |

| Masked Secret Evidence & Fix Diff | Before & After Verification (`BLOCKED → PASS`) |
|---|---|
| ![Findings Masked Diff](docs/assets/02_findings_masked_diff.png) | ![Verify Pass](docs/assets/03_verify_blocked_to_pass.png) |

---

## System Architecture

```mermaid
flowchart LR
    U["ZIP Upload / Sample Repo"] --> G["Safe ZIP Guard<br/>(Zip-Slip, Symlink, Bomb, Size)"]
    G --> S1["Secret Scanner<br/>(SEC-001..005)"]
    G --> S2["Source Code Scanner<br/>(Python AST & JS/TS CODE-001..007)"]
    G --> S3["Config & CI Scanner<br/>(CFG-001..006)"]
    G --> S4["Dependency Scanner<br/>(DEP-001..003 · 17 CVEs)"]
    S1 & S2 & S3 & S4 --> I[".reposentryignore Filter<br/>& Context Classifier"]
    I --> C["Cross-Layer Correlator<br/>(CORR-001..003)"]
    C --> P["Policy Gate Engine<br/>(PASS / WARNING / BLOCKED)"]
    P --> R["Verdict · Remediation Diffs · MD/JSON Reports · SQLite Audit Log"]
```

---

## Core Modules & Rules

| Module | Coverage Highlights | Rules |
|---|---|---|
| **Secrets** | Prefixed tokens (`AKIA`, `ghp_`, `sk_live_`, `xox*`, `AIza`), PEM keys, inline DB URI credentials, entropy-checked variable assignments (filtering placeholders & UI suffixes), `.env` artifacts — masked & SHA-256 fingerprinted | `SEC-001` .. `SEC-005` |
| **Source Code** | **Python `ast.parse()`** (import-alias & tainted SQL tracking) + **JS/TS** (`.js/.jsx/.ts/.tsx/.mjs/.cjs`): `eval`/`exec`/`new Function`, unsafe `pickle`/`yaml.load`, `shell=True`/`child_process`, dynamic SQL, weak `md5`/`sha1`, `verify=False`/`0.0.0.0`, Jinja2/React/DOM XSS | `CODE-001` .. `CODE-007` |
| **Deployment & CI** | Root `Dockerfile` (`USER`), privileged `docker-compose.yml` / Docker socket mounts, `DEBUG=True`, wildcard CORS, missing HTTP security headers, mutable-tag GitHub Actions (`uses: ...@vX`) | `CFG-001` .. `CFG-006` |
| **Dependencies** | Parses `requirements.txt`, `package.json`, and transitive `package-lock.json` against **17 curated PyPI & npm advisories** (`backend/data/advisories.json`), separating confirmed CVEs from unpinned/outdated specs | `DEP-001` .. `DEP-003` |
| **Correlations** | Compound attack chains across secrets + debug/bind exposure, code sinks + root/privileged containers, and CVEs + missing CORS/HTTP headers | `CORR-001` .. `CORR-003` |

---

## Security Guarantees

- **Zero Code Execution:** Uploaded repositories are never imported, installed, or executed (`ast.parse()`, YAML/JSON, and static regex only).
- **Zero External LLM Transmission:** All scanning and remediation generation runs locally with no uploaded code sent to external AI services.
- **Secret Redaction:** Raw token values are masked immediately upon detection and replaced with SHA-256 fingerprints in SQLite and exported reports.
- **Fail-Closed Archive Sandbox:** Enforces Zip-Slip (`..`, absolute paths, null bytes), empty/corrupt archive rejection (`ZIP_EMPTY`, `INVALID_ZIP`), symlink rejection (`ZIP_SYMLINK_REJECTED` with explicit opt-in `skip_symlinks=true` UI retry), `10 MB` upload / `25 MB` extracted / `500`-file / `1 MB` per-file caps, and automatic temporary directory cleanup.

---

## Engineering Trade-offs

- **Zero execution (`ast.parse()` / regex / YAML) over container sandboxing:** Prevents RCE during untrusted archive scans and keeps sample scans in single-digit milliseconds, at the tradeoff of not detecting purely dynamic runtime exploits.
- **Fail-closed ZIP guard with explicit `skip_symlinks` opt-in:** Blocks Zip-Slip, bombs, and symlinks by default (`400`/`413`) while still letting engineers audit real-world repos like `psf/requests` safely.
- **Local deterministic engine over external LLM calls:** Ensures source code and masked/SHA-256-fingerprinted secrets never leave the deployment boundary.

Full write-up: **[docs/ENGINEERING_JOURNEY.md](docs/ENGINEERING_JOURNEY.md)**.

---

## Real-World Evaluation Snapshot (`strict_prod`)

Verified against freshly downloaded GitHub archives, malformed error inputs, and `Bandit 1.9.4`:

- **Vulnerable Apps Caught Accurately:**
  - `snoopysecurity/dvws-node`: **`BLOCKED`** (`10` blocking / `113` total) — `.env` secrets, root `Dockerfile`, `tar@6.2.1` (`CVE-2026-31802`), JS `eval`/`new Function`, `child_process` shell sink, and `CORR-002` attack path.
  - `snyk-labs/nodejs-goof`: **`BLOCKED`** (`32` blocking / `58` total) — `routes/index.js` `child_process` command injection (`3` hits), `ejs` (`CVE-2024-33883`), `handlebars` (`CVE-2019-19919`), `minimist`, `lodash`, `Dockerfile`, and workflow pins.
  - `OWASP/NodeGoat`: **`BLOCKED`** (`30` blocking / `63` total) — `contributions.js` `eval()`, `Gruntfile.js` `child_process`, `tar`, `ws`, `handlebars`, `minimist`, `lodash`, and `server.key`.
- **Precision & Noise Comparison vs. `Bandit 1.9.4`:**
  - `01_dvpwa`: Bandit reported `2` findings and missed container/config layers; RepoSentry flagged **`11` findings (`BLOCKED`)** across Code + Config + `CORR-002`.
  - `psf/requests` (with opt-in symlink skip): Bandit emitted `708` warnings (`581 LOW` noise); RepoSentry scanned `122` files, downgraded test PEM keys (`tests/certs/`), and issued **`WARNING` (`0` blocking)**.
  - `expressjs/express`: **`WARNING` (`0` blocking)** across `216` source files.
- **Malformed & Attack Archive Guards:** Verified `400 ZIP_EMPTY`, `400 INVALID_ZIP` (truncated/HTML files), `400 ZIP_PATH_TRAVERSAL`, `400 ZIP_SYMLINK_REJECTED`, and `413 ZIP_SIZE_EXCEEDED` (`>10 MB` archives like `juice-shop` / `fastapi`).

---

## Tech Stack

- **Backend:** Python 3.12+, FastAPI, Pydantic, Packaging, PyYAML, SQLite (`backend/app`)
- **Frontend:** React 19, TypeScript, Vite, Tailwind CSS v4, Recharts, Lucide React (`frontend/src`)
- **Testing:** Pytest (`29` tests), Vitest + Testing Library (`2` smoke specs)

---

## Quick Start

### 1. Local Development

```powershell
# Terminal 1 — Backend API (http://127.0.0.1:8000)
cd backend
pip install -r requirements.txt
python -m uvicorn app.main:app --reload --port 8000

# Terminal 2 — Frontend UI (http://127.0.0.1:5173)
cd frontend
npm install
npm run dev
```

### 2. Single-Container Docker

```bash
docker build -t reposentry .
docker run -p 8000:8000 reposentry
```

---

## Deployment

- **Vercel:** Configured via [`vercel.json`](vercel.json), [`pyproject.toml`](pyproject.toml), [`server.py`](server.py), and root [`requirements.txt`](requirements.txt) (builds `frontend/dist` and serves the FastAPI ASGI app with `/tmp/reposentry.db`).
- **Render (Docker Blueprint):** Connect this repository in Render (`New -> Blueprint`) using [`render.yaml`](render.yaml) and [`Dockerfile`](Dockerfile) (health check: `/api/health`).

---

## Verification & Tests

```powershell
# Backend unit, scanner, ZIP-guard, and E2E tests
python -m pytest backend/tests -v

# Frontend TypeScript check, Vitest suite, and production bundle
cd frontend
npx tsc --noEmit
npm test -- --run
npm run build
```

---

## License & Attribution

Released under the [MIT License](LICENSE).  
Upstream origin: [`yasheswar/RepoSentry`](https://github.com/yasheswar/RepoSentry) · Interview showcase, live E2E verification, and engineering case study maintained by [Rudra Pratap Singh (`rudrasingh-io`)](https://github.com/rudrasingh-io).
