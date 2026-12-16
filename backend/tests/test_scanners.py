"""Unit tests for Secret, Source Code, Deployment Config, and Dependency scanners."""

from app.ingestion.zip_guard import RepoFile
from app.models.findings import DetectionBasis, FileContext, Severity
from app.scanners.base import sha256_hex
from app.scanners.code_scanner import SourceCodeScanner
from app.scanners.config_scanner import ConfigScanner
from app.scanners.dependency_scanner import DependencyScanner
from app.scanners.secret_scanner import SecretScanner


def _rf(rel_path: str, content: str, context: FileContext = FileContext.PRODUCTION) -> RepoFile:
    return RepoFile(
        rel_path=rel_path,
        content=content,
        context=context,
        size_bytes=len(content.encode("utf-8")),
        sha256=sha256_hex(content),
    )


def test_secret_scanner_masks_secrets_and_ignores_placeholders() -> None:
    raw_token = "sk_" + "live_9876543210SecretDemo"
    raw_pw = "ProdDbPass123!"
    content = (
        f'STRIPE_KEY = "{raw_token}"\n'
        f'DB = "postgresql://user:{raw_pw}@localhost:5432/app"\n'
        'API_KEY = "changeme"\n'
        'openai_api_key = "env(OPENAI_API_KEY)"\n'
        'DATA_API_KEY = ".data-api"\n'
        'SECRET = "SECRET"\n'
        'passwordError = "Password must be at least 8 characters"\n'
        'passwordSessionStatus = "session-updated"\n'
        'EXAMPLE_ENV = os.getenv("API_KEY")\n'
    )
    findings = SecretScanner().scan([_rf("app/settings.py", content)])
    rule_ids = [f.rule_id for f in findings]
    assert "SEC-001" in rule_ids
    assert "SEC-003" in rule_ids
    assert len(findings) == 2

    # Ensure raw secrets are NEVER exposed in evidence
    for f in findings:
        assert raw_token not in f.evidence.snippet
        assert raw_pw not in f.evidence.snippet
        assert f.evidence.fingerprint_sha256 is not None


def test_secret_scanner_env_vs_env_example() -> None:
    env_file = _rf(".env", "JWT_SECRET=super_long_secret_value_123\n", FileContext.DEPLOYMENT)
    example_file = _rf(".env.example", "JWT_SECRET=your_secret\n", FileContext.DEPLOYMENT)
    findings = SecretScanner().scan([env_file, example_file])
    assert len(findings) == 1
    assert findings[0].rule_id == "SEC-005"
    assert "super_long_secret_value_123" not in findings[0].evidence.snippet


def test_code_scanner_detects_ast_sinks_and_avoids_safe_alternatives() -> None:
    vuln_py = (
        "import ast, yaml, subprocess, sqlite3, hashlib, requests\n"
        "def bad(x, cur, uid):\n"
        "    eval(x)\n"
        "    yaml.load(x)\n"
        "    subprocess.run(x, shell=True)\n"
        "    cur.execute(f'SELECT * FROM t WHERE id={uid}')\n"
        "    hashlib.md5(b'pw')\n"
        "    requests.get('https://example.com', verify=False)\n"
        "def good(x, cur, uid):\n"
        "    ast.literal_eval(x)\n"
        "    yaml.safe_load(x)\n"
        "    subprocess.run(['echo', x], shell=False)\n"
        "    cur.execute('SELECT * FROM t WHERE id=?', (uid,))\n"
        "    hashlib.md5(b'etag', usedforsecurity=False)\n"
    )
    findings = SourceCodeScanner().scan([_rf("app/worker.py", vuln_py)])
    rules = {f.rule_id for f in findings}
    assert rules == {"CODE-001", "CODE-002", "CODE-003", "CODE-004", "CODE-005", "CODE-006"}
    assert len(findings) == 6
    assert all(f.detection_basis == DetectionBasis.AST_PATTERN for f in findings)


def test_code_scanner_tracks_imported_aliases_tainted_sql_vars_and_autoescape() -> None:
    py_code = (
        "from hashlib import md5\n"
        "def bad(cur, name, app):\n"
        "    q = \"INSERT INTO students (name) VALUES ('%(name)s')\" % {'name': name}\n"
        "    cur.execute(q)\n"
        "    setup_jinja(app, autoescape=False)\n"
        "    return md5(name.encode()).hexdigest()\n"
    )
    findings = SourceCodeScanner().scan([_rf("sqli/dao/student.py", py_code)])
    rules = {f.rule_id for f in findings}
    assert {"CODE-004", "CODE-005", "CODE-007"}.issubset(rules)


def test_code_scanner_js_ts_rules_and_no_regex_exec_false_positive() -> None:
    js_vuln = (
        "const { exec } = require('child_process');\n"
        "function run(id, cmd, html) {\n"
        "  eval(cmd);\n"
        "  exec('ls ' + cmd);\n"
        "  db.query(`SELECT * FROM users WHERE id = ${id}`);\n"
        "  document.getElementById('x').innerHTML = html;\n"
        "  https.get('https://a.test', { rejectUnauthorized: false });\n"
        "}\n"
    )
    js_safe_regex = (
        "const re = /token=(\\w+)/;\n"
        "export function parse(s) { return re.exec(s); }\n"
    )
    findings = SourceCodeScanner().scan([
        _rf("api/routes.js", js_vuln),
        _rf("api/parser.ts", js_safe_regex),
    ])
    assert {f.rule_id for f in findings} == {"CODE-001", "CODE-003", "CODE-004", "CODE-006", "CODE-007"}
    assert all(f.file == "api/routes.js" for f in findings)


def test_config_scanner_audits_docker_compose_cors_headers_and_gha() -> None:
    files = [
        _rf("Dockerfile", "FROM python:3.11\nUSER root\nCMD ['python', 'app.py']\n", FileContext.DEPLOYMENT),
        _rf("docker-compose.yml", "services:\n  api:\n    privileged: true\n", FileContext.DEPLOYMENT),
        _rf("app/api.py", "from fastapi import FastAPI\napp = FastAPI()\nallow_origins=['*']\nallow_credentials=True\n"),
        _rf(".github/workflows/ci.yml", "on: pull_request_target\nsteps:\n  - uses: actions/checkout@v4\n  - run: echo ${{ github.event.pull_request.title }}\n", FileContext.CI),
    ]
    findings = ConfigScanner().scan(files)
    rules = {f.rule_id for f in findings}
    assert {"CFG-001", "CFG-002", "CFG-004", "CFG-005", "CFG-006"}.issubset(rules)

    # Safe GitHub Actions workflow using env: indirection + SHA pinning should produce 0 findings
    safe_gha = _rf(
        ".github/workflows/safe.yml",
        "on: pull_request\nsteps:\n  - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11\n    env:\n      TITLE: ${{ github.event.pull_request.title }}\n    run: echo \"$TITLE\"\n",
        FileContext.CI,
    )
    assert ConfigScanner().scan([safe_gha]) == []


def test_dependency_scanner_distinguishes_cve_vs_unpinned_vs_outdated() -> None:
    req = _rf(
        "requirements.txt",
        "pyyaml==5.3.1\nrequests\nfastapi==0.100.0\n",
        FileContext.DEPLOYMENT,
    )
    pkg = _rf(
        "package.json",
        '{\n  "dependencies": {\n    "lodash": "4.17.20",\n    "express": "*"\n  }\n}\n',
        FileContext.DEPLOYMENT,
    )
    findings = DependencyScanner().scan([req, pkg])
    by_pkg = {f.evidence.metadata["package"]: f for f in findings}

    assert by_pkg["pyyaml"].rule_id == "DEP-001"
    assert by_pkg["pyyaml"].detection_basis == DetectionBasis.ADVISORY_MATCH
    assert by_pkg["pyyaml"].severity == Severity.CRITICAL

    assert by_pkg["lodash"].rule_id == "DEP-001"
    assert by_pkg["lodash"].severity == Severity.HIGH

    assert by_pkg["requests"].rule_id == "DEP-002"
    assert by_pkg["requests"].detection_basis == DetectionBasis.UNPINNED_DEPENDENCY

    assert by_pkg["express"].rule_id == "DEP-002"

    assert by_pkg["fastapi"].rule_id == "DEP-003"
    assert by_pkg["fastapi"].detection_basis == DetectionBasis.OUTDATED_BASELINE
    assert by_pkg["fastapi"].severity == Severity.INFO
