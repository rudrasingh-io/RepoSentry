# Security Rules & Suppression Reference

## Rule Catalog

### Secrets (`SEC-*`)

| Rule ID | Name | Default Severity |
|---|---|---|
| `SEC-001` | Known Prefixed API Token (`AKIA`, `ghp_`, `github_pat_`, `sk_live_`, `sk_test_`, `xox*`, `AIza`) | `CRITICAL` |
| `SEC-002` | Exposed Private Key Header (`-----BEGIN ... PRIVATE KEY-----`) | `CRITICAL` |
| `SEC-003` | Hardcoded Database Password in Connection URI | `CRITICAL` |
| `SEC-004` | Hardcoded Credential Assignment (with placeholder & UI suffix filtering) | `HIGH` |
| `SEC-005` | Committed `.env` Secret or Tracked Key/Certificate Artifact | `HIGH` / `MEDIUM` |

### Source Code (`CODE-*`)

| Rule ID | Pattern Coverage | Default Severity |
|---|---|---|
| `CODE-001` | Dynamic code execution (`eval`, `exec`, JS `new Function`) | `HIGH` |
| `CODE-002` | Unsafe deserialization (`pickle`, `marshal`, unguarded `yaml.load`) | `HIGH` |
| `CODE-003` | OS command injection (`subprocess(..., shell=True)`, `os.system`, JS `child_process` shell sinks) | `HIGH` |
| `CODE-004` | Dynamic SQL construction (f-strings, `%`, `.format`, `+`, JS template interpolation in SQL calls) | `HIGH` |
| `CODE-005` | Weak cryptographic hash (`md5` / `sha1` without `usedforsecurity=False`) | `MEDIUM` |
| `CODE-006` | Unverified TLS (`verify=False`, `rejectUnauthorized: false`) & `0.0.0.0` binding | `MEDIUM` |
| `CODE-007` | XSS / unescaped HTML sink (Jinja2 `autoescape=False`, `dangerouslySetInnerHTML`, `innerHTML`, `document.write`) | `HIGH` |

### Deployment & CI Config (`CFG-*`)

| Rule ID | Check | Default Severity |
|---|---|---|
| `CFG-001` | `Dockerfile` missing non-root `USER` or configured as `USER root` | `HIGH` |
| `CFG-002` | Privileged container or Docker socket mount in `docker-compose.yml` | `CRITICAL` |
| `CFG-003` | Production debug mode enabled (`DEBUG=True`) | `HIGH` |
| `CFG-004` | Permissive wildcard CORS (`*`) | `MEDIUM` |
| `CFG-005` | Missing HTTP security headers in web app / proxy config | `MEDIUM` |
| `CFG-006` | Unpinned GitHub Action `uses:` tag instead of 40-char commit SHA | `MEDIUM` |

### Dependencies (`DEP-*`) & Cross-Layer Correlations (`CORR-*`)

| Rule ID | Check | Default Severity |
|---|---|---|
| `DEP-001` | Version matches curated advisory in `backend/data/advisories.json` (17 PyPI/npm CVEs) | `CRITICAL` / `HIGH` / `MEDIUM` |
| `DEP-002` | Unpinned or floating version range | `LOW` |
| `DEP-003` | Package below baseline minimum version (without mapped advisory) | `INFO` |
| `CORR-001` | Committed credentials paired with debug mode or `0.0.0.0` binding | `CRITICAL` |
| `CORR-002` | Code execution / SQLi sink inside root or privileged container | `CRITICAL` |
| `CORR-003` | Known dependency CVE exposed behind wildcard CORS / missing security headers | `CRITICAL` / `HIGH` |

## Suppression via `.reposentryignore`

Place an optional `.reposentryignore` file at the repository root:

```gitignore
# Suppress all findings in legacy fixtures
legacy/**

# Suppress a single rule on a specific file path
rule:CODE-005:app/legacy_checksum.py
```

Suppressed findings are omitted from gate blocking while preserving an audit trail via `suppressed_count`.
