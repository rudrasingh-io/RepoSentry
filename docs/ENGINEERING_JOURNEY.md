# Engineering Journey & Architecture Case Study

**Project:** RepoSentry — Deterministic Pre-Deployment Release Readiness Gate  
**Live Deployment:** [reposentry-psi.vercel.app](https://reposentry-psi.vercel.app)  
**Track / Context:** Built for **Technoverse · Solvex (Theme 04: Cybersecurity, Privacy and Digital Trust)**  
**Maintainer / Fork Showcase:** [Rudra Pratap Singh (`rudrasingh-io`)](https://github.com/rudrasingh-io) · Upstream: [yasheswar/RepoSentry](https://github.com/yasheswar/RepoSentry)

---

## 1. Why I Built / Showcased RepoSentry

Modern engineering teams face two opposing failures right before deployment:

1. **Tool Fragmentation:** Language-specific SAST tools inspect Python or JavaScript in isolation while ignoring committed `.env` secrets, root `Dockerfile` privileges, `docker-compose.yml` socket mounts, and mutable `@vX` GitHub Action tags.
2. **Alert Fatigue Without a Decision:** Running traditional scanners on real repositories produces hundreds or thousands of low-signal warnings (for example, `Bandit 1.9.4` emits `708` alerts on `psf/requests` and `1,740` alerts on `pallets/werkzeug`), without answering the release question: **Can we safely deploy this build?**

**RepoSentry** replaces fragmented warnings with one deterministic, zero-execution **Release Readiness Gate** (`PASS`, `WARNING`, or `BLOCKED`) backed by line-level evidence, cross-layer attack correlation, and one-click fix diffs.

---

## 2. Key Architectural Decisions & Engineering Tradeoffs

| Decision | Choice Made | Why (Tradeoff & Security Rationale) |
|---|---|---|
| **Static Analysis vs. Sandbox Execution** | **Zero execution** (`ast.parse()`, YAML/JSON, static regex) | Uploaded repositories are never imported, installed, or executed—eliminating RCE risk during scanning while keeping scans in the `2–10 ms` range for sample projects. |
| **Local Deterministic Engine vs. External LLM APIs** | **100% offline-safe local rules & templates** | Source code and secrets never leave the server boundary; raw credentials are masked immediately (e.g., `sk_t****7766`) and stored only as SHA-256 fingerprints. |
| **Fail-Closed Archive Ingestion (`zip_guard.py`)** | Reject traversal, bombs, >`10 MB` / `500` files, and symlinks by default | Protects the server from Zip-Slip (`..`, absolute paths, null bytes) and archive exhaustion; symlinks return `400 ZIP_SYMLINK_REJECTED` unless the user explicitly opts into `skip_symlinks=true`. |
| **Cross-Layer Correlation (`CORR-001..003`)** | Graph compound risks across Secrets, Code, Config, and Deps | A hardcoded credential (`SEC-*`) plus `DEBUG=True` (`CFG-003`) or a code sink (`CODE-*`) inside a root container (`CFG-001/002`) is far deadlier than each isolated alert. |
| **Line-Shift-Resilient Verification (`verifier.py`)** | Structural `match_key` diffing across scans | When developers apply fixes, line numbers shift. Matching by `match_key` reliably classifies findings as `Resolved`, `Remaining`, and `Newly Introduced`. |
| **Context-Aware Noise Reduction** | `file_classifier.py` + `.reposentryignore` | Test fixtures (`TEST`) and documentation (`DOCS`) are downgraded under production policies instead of blocking releases, while `.reposentryignore` tracks `suppressed_count` transparently. |

---

## 3. Challenges Solved During Development & Evaluation

1. **Real-World Symlinks (`psf/requests`) vs. Security:**  
   Scanning `psf/requests` initially triggered a fail-closed symlink rejection. Rather than weakening the archive sandbox globally, we kept `ZIP_SYMLINK_REJECTED` (`400`) as the secure default and added an explicit opt-in `skip_symlinks=true` retry path—allowing `psf/requests` to scan `122` files safely and downgrade test certificates to `WARNING` (`0` blocking).
2. **Reducing Secret & Regex False Positives:**  
   Naive regexes flag UI variable names (e.g., labels/placeholders) and JS regex `.exec()` calls. We refined `secret_scanner.py` with entropy thresholds plus placeholder/UI-suffix filtering, and gated `CODE-003` (`child_process`) in JS/TS on actual imports while using Python `ast.parse()` import-alias and tainted-SQL tracking.
3. **Serverless vs. Persistent Storage (`Vercel` vs. `Docker/Local`):**  
   Deploying a FastAPI + React/Vite app as a single Vercel unit (`server.py` + `vercel.json`) required routing SQLite (`DB_PATH`) to `/tmp/reposentry.db` when `VERCEL` is set. On local or Render Docker deployments, SQLite persists scan history (`Audit Log`) and live policy re-evaluations across requests; on stateless serverless instances, `/tmp` is per-instance, making the core single-request scan + `Verify` flow the ideal serverless demo path.

---

## 4. Real-World Evaluation & Verification

### Benchmark Highlights (`strict_prod`)

| Target | RepoSentry Verdict | Blocking / Total | Key Observation vs. `Bandit 1.9.4` |
|---|---|---|---|
| `snoopysecurity/dvws-node` | `BLOCKED` | `10 / 113` | Caught `.env` tokens, root `Dockerfile`, `tar` CVE, JS `eval` + `child_process`, and `CORR-002` |
| `snyk-labs/nodejs-goof` | `BLOCKED` | `32 / 58` | Caught `child_process` (`3` hits), `ejs`/`handlebars`/`minimist`/`lodash` CVEs, Docker, and CI pins |
| `OWASP/NodeGoat` | `BLOCKED` | `30 / 63` | Caught `eval()`, `child_process`, CVEs, and committed `server.key` |
| `01_dvpwa` | `BLOCKED` | `9 / 11` | Bandit caught only `2` Python alerts and missed container/config/`CORR-002` layers |
| `psf/requests` *(skip symlinks)* | `WARNING` | `0 / 14` | Downgraded test certs (`122` files); Bandit emitted `708` alerts (`581 LOW`) |
| `expressjs/express` | `WARNING` | `0 / 46` | `0` blocking false positives across `216` source files |
| **RepoSentry Self-Audit** | `PASS` | `0 / 0` | Own `backend/app`, `Dockerfile`, and `render.yaml` pass `strict_prod` |

### Automated & Live E2E Verification

- **Backend Suite (`python -m pytest backend/tests -v`):** **29 passed** covering `zip_guard`, AST/JS/config/dependency scanners, `.reposentryignore`, SQLite schema migration, line-shift verification, and FastAPI E2E endpoints.
- **Frontend Suite (`npm test -- --run`):** **2 passed** (`App.smoke.test.tsx`) + clean TypeScript & Vite production build.
- **Live Browser E2E Check (`reposentry-psi.vercel.app` & `localhost:5173`):** Confirmed `Sample 01` (`BLOCKED — 13 Blocking`, `17` findings, `CORR-001..003`), masked secret evidence (`sk_t****7766`), `Verify` with `Sample 03` (`BLOCKED → PASS`, `17` resolved, `0` remaining), and `Sample 02` (`WARNING`, `0` blocking).

---

## 5. Visual Walkthrough

| Step | Screen | What It Demonstrates |
|---|---|---|
| **1. Gate Launcher** | ![Launcher](assets/00_new_scan_launcher.png) | Policy selection (`Strict Production Gate` vs. `Staging`), fail-closed `.zip` dropzone, and offline-ready sample benchmarks |
| **2. Blocked Verdict & Correlations** | ![Overview Blocked](assets/01_overview_blocked.png) | `BLOCKED — 13 Blocking` decision, 4-layer status, `Fastest Path to PASS`, and animated `Cross-Layer Correlation Graph` |
| **3. Masked Evidence & Fix Diff** | ![Findings Diff](assets/02_findings_masked_diff.png) | Automatic secret redaction (`sk_t****7766`), Shannon entropy (`4.23 bits / char`), `Policy Trace`, and actionable `Suggested Fix Diff` |
| **4. Before & After Verification** | ![Verify Pass](assets/03_verify_blocked_to_pass.png) | Structural `match_key` comparison proving remediation (`BLOCKED → PASS`, `17` resolved, `0` remaining, `0` regressions) |
