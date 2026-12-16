"""Secret and credential exposure scanner (SEC-001 through SEC-005)."""

from pathlib import PurePosixPath
import re

from app.ingestion.zip_guard import RepoFile
from app.models.findings import Confidence, DetectionBasis, Finding, ModuleType, Severity
from app.scanners.base import BaseScanner, build_finding, mask_secret, sha256_hex, shannon_entropy

_PREFIXED_SECRET_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    ("AWS Access Key ID", re.compile(r"\b(AKIA[0-9A-Z]{16})\b"), "AWS IAM access key prefix"),
    ("GitHub Personal Access Token", re.compile(r"\b(ghp_[A-Za-z0-9]{20,})\b"), "GitHub PAT prefix"),
    ("GitHub Fine-Grained Token", re.compile(r"\b(github_pat_[A-Za-z0-9_]{20,})\b"), "GitHub fine-grained token"),
    ("Stripe Secret Key", re.compile(r"\b(sk_live_[A-Za-z0-9]{12,})\b"), "Stripe live secret key prefix"),
    ("Stripe Test-Style Secret Key", re.compile(r"\b(sk_test_[A-Za-z0-9]{16,})\b"), "Stripe secret key prefix"),
    ("Slack Bot/User Token", re.compile(r"\b(xox[baprs]-[A-Za-z0-9-]{10,})\b"), "Slack token prefix"),
    ("Google API Key", re.compile(r"\b(AIza[0-9A-Za-z\-_]{25,})\b"), "Google API key prefix"),
]

_PRIVATE_KEY_RE = re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----")

_DB_URI_RE = re.compile(
    r"((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^:\s'\"]+:([^@\s'\"]+)@[^\s'\"]+)",
    re.IGNORECASE,
)

_CREDENTIAL_ASSIGN_RE = re.compile(
    r"""(?ix)
    \b([A-Za-z0-9_]*(?:password|passwd|pwd|secret|secret_key|api_key|apikey|auth_token|access_token|jwt_secret|private_key)[A-Za-z0-9_]*)\b
    \s*(?:=|:)\s*
    (["'])([^"'\r\n]{6,})\2
    """
)

_ENV_LINE_RE = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+?)\s*$")

_PLACEHOLDERS = frozenset({
    "changeme",
    "change_me",
    "replace_me",
    "placeholder",
    "example",
    "your_api_key",
    "your_secret",
    "your_password",
    "dummy",
    "test",
    "testing",
    "localhost",
    "none",
    "null",
    "true",
    "false",
})


_NON_SECRET_VAR_SUFFIXES = (
    "error",
    "errormessage",
    "errmsg",
    "status",
    "label",
    "placeholder",
    "hint",
    "regex",
    "pattern",
)


def _is_placeholder(val: str) -> bool:
    lowered = val.strip().strip("'\"").lower()
    if lowered in _PLACEHOLDERS:
        return True
    if lowered.startswith(("your-", "your_", "<", "${", "{{", "env.", "env(", "process.env", "os.getenv", ".data-")):
        return True
    if set(lowered) <= {"x", "*", ".", "-", "_"}:
        return True
    return False


class SecretScanner(BaseScanner):
    """Detects exposed API keys, private keys, DB passwords, and committed env secrets."""

    module = ModuleType.SECRET

    def scan(self, files: list[RepoFile], start_counter: int = 1) -> list[Finding]:
        findings: list[Finding] = []
        counter = start_counter

        for rf in files:
            filename = PurePosixPath(rf.rel_path).name.lower()
            is_env_file = filename == ".env" or (
                filename.startswith(".env.")
                and not filename.endswith((".example", ".sample", ".template"))
            )
            is_key_file = filename.endswith((".pem", ".key", ".p12"))

            if is_key_file and _PRIVATE_KEY_RE.search(rf.content) is None:
                findings.append(
                    build_finding(
                        counter=counter,
                        rule_id="SEC-005",
                        module=self.module,
                        title="Committed Private Key/Certificate File",
                        repo_file=rf,
                        line=1,
                        severity=Severity.HIGH,
                        confidence=Confidence.MEDIUM,
                        detection_basis=DetectionBasis.CONFIG_RULE,
                        snippet=f"Committed sensitive artifact: {rf.rel_path}",
                        matched_indicator=f"Sensitive file extension ({PurePosixPath(filename).suffix})",
                        remediation="Remove key/certificate files from version control and add *.pem/*.key to .gitignore.",
                        match_token=f"file:{rf.rel_path}",
                        fingerprint_sha256=rf.sha256,
                    )
                )
                counter += 1

            env_secret_lines: list[int] = []
            lines = rf.content.splitlines()

            for line_no, raw_line in enumerate(lines, start=1):
                stripped = raw_line.strip()
                if not stripped or stripped.startswith("#"):
                    continue

                matched_on_line = False

                # SEC-002: PEM Private Key Material
                if _PRIVATE_KEY_RE.search(raw_line):
                    fp = sha256_hex(stripped)
                    findings.append(
                        build_finding(
                            counter=counter,
                            rule_id="SEC-002",
                            module=self.module,
                            title="Exposed Private Key Header",
                            repo_file=rf,
                            line=line_no,
                            severity=Severity.CRITICAL,
                            confidence=Confidence.HIGH,
                            detection_basis=DetectionBasis.STATIC_REGEX,
                            snippet="-----BEGIN [REDACTED PRIVATE KEY]-----",
                            matched_indicator="PEM private key header detected",
                            remediation="Revoke the exposed key pair immediately, remove it from repository history, and inject keys via a secrets manager.",
                            match_token=f"pem:{fp[:12]}",
                            fingerprint_sha256=fp,
                        )
                    )
                    counter += 1
                    continue

                # SEC-001: Known Prefixed API Tokens
                for label, pattern, indicator in _PREFIXED_SECRET_PATTERNS:
                    match = pattern.search(raw_line)
                    if match:
                        token = match.group(1)
                        masked = mask_secret(token)
                        fp = sha256_hex(token)
                        entropy = round(shannon_entropy(token), 2)
                        redacted_line = raw_line.replace(token, masked)
                        findings.append(
                            build_finding(
                                counter=counter,
                                rule_id="SEC-001",
                                module=self.module,
                                title=f"Exposed {label}",
                                repo_file=rf,
                                line=line_no,
                                column=match.start(1) + 1,
                                severity=Severity.CRITICAL,
                                confidence=Confidence.HIGH,
                                detection_basis=DetectionBasis.STATIC_REGEX,
                                snippet=redacted_line,
                                matched_indicator=f"{indicator} (entropy {entropy} bits/char)",
                                remediation="Revoke/rotate the exposed token immediately and replace it with an environment variable reference.",
                                match_token=f"sha256:{fp[:12]}",
                                fingerprint_sha256=fp,
                                metadata={"entropy": entropy, "secret_type": label},
                            )
                        )
                        counter += 1
                        matched_on_line = True
                        break

                if matched_on_line:
                    continue

                # SEC-003: Hardcoded Database Credentials in URI
                db_match = _DB_URI_RE.search(raw_line)
                if db_match:
                    full_uri = db_match.group(1)
                    raw_pw = db_match.group(2)
                    if not _is_placeholder(raw_pw):
                        masked_pw = mask_secret(raw_pw)
                        fp = sha256_hex(full_uri)
                        redacted_line = raw_line.replace(f":{raw_pw}@", f":{masked_pw}@")
                        findings.append(
                            build_finding(
                                counter=counter,
                                rule_id="SEC-003",
                                module=self.module,
                                title="Hardcoded Database Password in Connection URI",
                                repo_file=rf,
                                line=line_no,
                                column=db_match.start(1) + 1,
                                severity=Severity.CRITICAL,
                                confidence=Confidence.HIGH,
                                detection_basis=DetectionBasis.STATIC_REGEX,
                                snippet=redacted_line,
                                matched_indicator="Database connection string containing inline credentials",
                                remediation="Rotate database credentials and supply DATABASE_URL via runtime environment secrets.",
                                match_token=f"dburi:{fp[:12]}",
                                fingerprint_sha256=fp,
                            )
                        )
                        counter += 1
                        continue

                # SEC-004: Hardcoded Credential Assignments (Source / Config)
                assign_match = _CREDENTIAL_ASSIGN_RE.search(raw_line)
                if assign_match:
                    var_name = assign_match.group(1)
                    secret_val = assign_match.group(3)
                    is_non_secret_ui_var = var_name.lower().endswith(_NON_SECRET_VAR_SUFFIXES)
                    is_enum_label = (
                        secret_val.lower() == var_name.lower()
                        or bool(re.fullmatch(r"[A-Z][A-Z0-9_]{2,}", secret_val))
                    )
                    if not _is_placeholder(secret_val) and not is_enum_label and not is_non_secret_ui_var:
                        entropy = round(shannon_entropy(secret_val), 2)
                        is_high_conf = entropy >= 3.0 or len(secret_val) >= 12
                        fp = sha256_hex(f"{var_name}:{secret_val}")
                        redacted_line = raw_line.replace(secret_val, mask_secret(secret_val))
                        findings.append(
                            build_finding(
                                counter=counter,
                                rule_id="SEC-004",
                                module=self.module,
                                title=f"Hardcoded Credential Assignment ({var_name})",
                                repo_file=rf,
                                line=line_no,
                                column=assign_match.start(1) + 1,
                                severity=Severity.HIGH,
                                confidence=Confidence.HIGH if is_high_conf else Confidence.MEDIUM,
                                detection_basis=(
                                    DetectionBasis.ENTROPY_HEURISTIC
                                    if is_high_conf
                                    else DetectionBasis.STATIC_REGEX
                                ),
                                snippet=redacted_line,
                                matched_indicator=f"Credential variable '{var_name}' assigned literal (entropy {entropy})",
                                remediation="Move credential values out of committed files into environment variables or secret stores.",
                                match_token=f"cred:{var_name.lower()}:{fp[:12]}",
                                fingerprint_sha256=fp,
                                metadata={"variable_name": var_name, "entropy": entropy},
                            )
                        )
                        counter += 1
                        continue

                # SEC-005 (Line-level inside .env files)
                if is_env_file:
                    env_match = _ENV_LINE_RE.match(raw_line)
                    if env_match:
                        key_name = env_match.group(1)
                        raw_val = env_match.group(2).strip().strip("'\"")
                        if (
                            any(k in key_name.lower() for k in ("key", "secret", "pass", "token", "pwd", "dsn"))
                            and len(raw_val) >= 6
                            and not _is_placeholder(raw_val)
                        ):
                            env_secret_lines.append(line_no)
                            fp = sha256_hex(f"{key_name}:{raw_val}")
                            findings.append(
                                build_finding(
                                    counter=counter,
                                    rule_id="SEC-005",
                                    module=self.module,
                                    title=f"Committed Secret in Environment File ({key_name})",
                                    repo_file=rf,
                                    line=line_no,
                                    severity=Severity.HIGH,
                                    confidence=Confidence.HIGH,
                                    detection_basis=DetectionBasis.CONFIG_RULE,
                                    snippet=f"{key_name}={mask_secret(raw_val)}",
                                    matched_indicator=f"Non-empty sensitive key '{key_name}' in committed {filename}",
                                    remediation="Exclude .env files via .gitignore and keep only placeholder templates (.env.example) in version control.",
                                    match_token=f"env:{key_name.lower()}:{fp[:12]}",
                                    fingerprint_sha256=fp,
                                    metadata={"variable_name": key_name},
                                )
                            )
                            counter += 1

            if is_env_file and not env_secret_lines and rf.content.strip():
                findings.append(
                    build_finding(
                        counter=counter,
                        rule_id="SEC-005",
                        module=self.module,
                        title="Committed Environment Configuration File",
                        repo_file=rf,
                        line=1,
                        severity=Severity.MEDIUM,
                        confidence=Confidence.MEDIUM,
                        detection_basis=DetectionBasis.CONFIG_RULE,
                        snippet=f"Committed file: {rf.rel_path}",
                        matched_indicator=f"Environment file '{filename}' tracked in repository",
                        remediation="Add .env* to .gitignore and provide .env.example with placeholder values only.",
                        match_token=f"envfile:{rf.rel_path}",
                        fingerprint_sha256=rf.sha256,
                    )
                )
                counter += 1

        return findings
