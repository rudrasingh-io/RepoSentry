"""Deployment, container, web middleware, and CI/CD configuration scanner (CFG-001 through CFG-006)."""

from pathlib import PurePosixPath
import re
import yaml

from app.ingestion.zip_guard import RepoFile
from app.models.findings import Confidence, DetectionBasis, FileContext, Finding, ModuleType, Severity
from app.scanners.base import BaseScanner, build_finding, sha256_hex

_DEBUG_TRUE_RE = re.compile(
    r"(?i)^\s*(?:DEBUG|FLASK_DEBUG|APP_DEBUG)\s*[:=]\s*(?:true|1|yes|['\"]true['\"])\s*(?:#.*)?$"
)
_PY_DEBUG_CALL_RE = re.compile(
    r"(?:\.run|Application|Flask|FastAPI)\([^)]{0,240}\bdebug\s*=\s*True",
    re.DOTALL,
)
_CORS_STAR_CREDS_RE = re.compile(
    r"(?is)allow_origins\s*=\s*\[\s*['\"]\*['\"]\s*\].*?allow_credentials\s*=\s*True"
    r"|allow_credentials\s*=\s*True.*?allow_origins\s*=\s*\[\s*['\"]\*['\"]\s*\]"
)
_CORS_WILDCARD_RE = re.compile(
    r"""(?i)(?:allow_origins\s*=\s*\[\s*['"]\*['"]\s*\]|Access-Control-Allow-Origin['":\s]+\*)"""
)


def _find_wildcard_cors_line(content: str) -> int | None:
    for line_no, line in enumerate(content.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if "suggested_fix_diff" in stripped or stripped.startswith(("'- ", '"- ')):
            continue
        if _CORS_WILDCARD_RE.search(stripped):
            return line_no
    return None
_SECURITY_HEADERS = (
    "strict-transport-security",
    "x-content-type-options",
    "x-frame-options",
    "content-security-policy",
)
_SHA_PIN_RE = re.compile(r"@[0-9a-f]{40}\b")
_GHA_EXPR_IN_RUN_RE = re.compile(r"\$\{\{\s*github\.event\.[^}]+\}\}")


class ConfigScanner(BaseScanner):
    """Audits Dockerfiles, Compose files, debug flags, CORS, headers, and GitHub Actions."""

    module = ModuleType.CONFIG

    def scan(self, files: list[RepoFile], start_counter: int = 1) -> list[Finding]:
        findings: list[Finding] = []
        counter = start_counter

        web_app_files: list[RepoFile] = []
        found_security_headers = False

        for rf in files:
            norm = rf.rel_path.lower()
            filename = PurePosixPath(norm).name

            lower_content = rf.content.lower()
            if any(h in lower_content for h in _SECURITY_HEADERS):
                found_security_headers = True
            if (
                rf.context in (FileContext.PRODUCTION, FileContext.DEPLOYMENT)
                and any(tok in lower_content for tok in ("fastapi(", "flask(", "express(", "application("))
            ):
                web_app_files.append(rf)

            # CFG-001: Dockerfile checks
            if filename == "dockerfile" or filename.startswith("dockerfile."):
                counter = self._scan_dockerfile(rf, findings, counter)

            # CFG-002: Docker Compose checks
            if filename in ("docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"):
                counter = self._scan_compose(rf, findings, counter)

            # CFG-003: Debug mode checks
            if not filename.endswith(".example"):
                matched_debug_lines: set[int] = set()
                for line_no, line in enumerate(rf.content.splitlines(), start=1):
                    if _DEBUG_TRUE_RE.match(line):
                        matched_debug_lines.add(line_no)
                        findings.append(
                            build_finding(
                                counter=counter,
                                rule_id="CFG-003",
                                module=self.module,
                                title="Debug Mode Enabled in Configuration/Application",
                                repo_file=rf,
                                line=line_no,
                                severity=Severity.HIGH,
                                confidence=Confidence.HIGH,
                                detection_basis=DetectionBasis.CONFIG_RULE,
                                snippet=line.strip(),
                                matched_indicator="Debug mode enabled (exposes stack traces/interactive debuggers)",
                                remediation="Set DEBUG=False / debug=False for deployment builds and control locally via environment overrides.",
                                match_token=f"debug:{sha256_hex(line.strip())[:10]}",
                            )
                        )
                        counter += 1
                uncommented = "\n".join(
                    "" if ln.lstrip().startswith("#") else ln
                    for ln in rf.content.splitlines()
                )
                for dbg_match in _PY_DEBUG_CALL_RE.finditer(uncommented):
                    line_no = uncommented[: dbg_match.start()].count("\n") + 1
                    if line_no not in matched_debug_lines:
                        matched_debug_lines.add(line_no)
                        findings.append(
                            build_finding(
                                counter=counter,
                                rule_id="CFG-003",
                                module=self.module,
                                title="Debug Mode Enabled in Web Application",
                                repo_file=rf,
                                line=line_no,
                                severity=Severity.HIGH,
                                confidence=Confidence.HIGH,
                                detection_basis=DetectionBasis.CONFIG_RULE,
                                snippet=self._line_at(rf.content, line_no),
                                matched_indicator="Application constructed or started with debug=True",
                                remediation="Disable debug=True in production builds and control via environment variables.",
                                match_token=f"pydebug:{rf.rel_path}:{line_no}",
                            )
                        )
                        counter += 1

            # CFG-004: Insecure CORS
            if _CORS_STAR_CREDS_RE.search(rf.content):
                line_no = self._find_line(rf.content, "allow_origins")
                findings.append(
                    build_finding(
                        counter=counter,
                        rule_id="CFG-004",
                        module=self.module,
                        title="Wildcard CORS Allowed with Credentials",
                        repo_file=rf,
                        line=line_no,
                        severity=Severity.HIGH,
                        confidence=Confidence.HIGH,
                        detection_basis=DetectionBasis.CONFIG_RULE,
                        snippet=self._line_at(rf.content, line_no),
                        matched_indicator="Wildcard origin '*' paired with allow_credentials=True",
                        remediation="Restrict allow_origins to explicit trusted frontend domains.",
                        match_token="cors:wildcard_creds",
                    )
                )
                counter += 1
            elif (cors_line := _find_wildcard_cors_line(rf.content)) is not None:
                findings.append(
                    build_finding(
                        counter=counter,
                        rule_id="CFG-004",
                        module=self.module,
                        title="Permissive Wildcard CORS Policy",
                        repo_file=rf,
                        line=cors_line,
                        severity=Severity.MEDIUM,
                        confidence=Confidence.MEDIUM,
                        detection_basis=DetectionBasis.CONFIG_RULE,
                        snippet=self._line_at(rf.content, cors_line),
                        matched_indicator="Wildcard '*' origin in CORS configuration",
                        remediation="Replace '*' with an explicit allowlist of authorized origins.",
                        match_token="cors:wildcard",
                    )
                )
                counter += 1

            # CFG-006: GitHub Actions workflows
            if norm.startswith(".github/workflows/") and filename.endswith((".yml", ".yaml")):
                counter = self._scan_github_workflow(rf, findings, counter)

        # CFG-005: Missing Security Headers across web application entrypoints
        if web_app_files and not found_security_headers:
            target_rf = web_app_files[0]
            findings.append(
                build_finding(
                    counter=counter,
                    rule_id="CFG-005",
                    module=self.module,
                    title="Missing HTTP Security Headers in Web Application/Proxy",
                    repo_file=target_rf,
                    line=1,
                    severity=Severity.MEDIUM,
                    confidence=Confidence.MEDIUM,
                    detection_basis=DetectionBasis.CONFIG_RULE,
                    snippet=f"Web framework detected in {target_rf.rel_path}; no security headers found.",
                    matched_indicator="None of HSTS, X-Content-Type-Options, X-Frame-Options, or CSP configured",
                    remediation="Add middleware or reverse-proxy headers (X-Content-Type-Options: nosniff, X-Frame-Options: DENY, Strict-Transport-Security, Content-Security-Policy).",
                    match_token=f"headers:{target_rf.rel_path}",
                )
            )
            counter += 1

        return findings

    def _scan_dockerfile(self, rf: RepoFile, findings: list[Finding], counter: int) -> int:
        lines = rf.content.splitlines()
        last_user: tuple[int, str] | None = None
        has_from = False

        for line_no, raw in enumerate(lines, start=1):
            stripped = raw.strip()
            upper = stripped.upper()
            if upper.startswith("USER "):
                user_val = stripped[5:].strip().split()[0].lower()
                last_user = (line_no, user_val)
            elif upper.startswith("FROM "):
                has_from = True

        if last_user is not None and last_user[1] in ("root", "0", "0:0"):
            findings.append(
                build_finding(
                    counter=counter,
                    rule_id="CFG-001",
                    module=self.module,
                    title="Container Explicitly Configured to Run as Root",
                    repo_file=rf,
                    line=last_user[0],
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    detection_basis=DetectionBasis.CONFIG_RULE,
                    snippet=lines[last_user[0] - 1].strip(),
                    matched_indicator="Dockerfile sets final USER to root",
                    remediation="Create and switch to a non-root user (e.g., USER appuser) before CMD/ENTRYPOINT.",
                    match_token="docker:user_root",
                )
            )
            counter += 1
        elif last_user is None and has_from:
            findings.append(
                build_finding(
                    counter=counter,
                    rule_id="CFG-001",
                    module=self.module,
                    title="Dockerfile Missing Non-Root USER Directive",
                    repo_file=rf,
                    line=1,
                    severity=Severity.HIGH,
                    confidence=Confidence.MEDIUM,
                    detection_basis=DetectionBasis.CONFIG_RULE,
                    snippet=lines[0].strip() if lines else "Dockerfile",
                    matched_indicator="No USER instruction found; container defaults to root UID 0",
                    remediation="Add a non-root user (`RUN useradd -m appuser` + `USER appuser`) in the Dockerfile.",
                    match_token="docker:missing_user",
                )
            )
            counter += 1

        return counter

    def _scan_compose(self, rf: RepoFile, findings: list[Finding], counter: int) -> int:
        lines = rf.content.splitlines()
        for line_no, raw in enumerate(lines, start=1):
            lower = raw.lower()
            if "privileged:" in lower and "true" in lower:
                findings.append(
                    build_finding(
                        counter=counter,
                        rule_id="CFG-002",
                        module=self.module,
                        title="Privileged Container Mode Enabled",
                        repo_file=rf,
                        line=line_no,
                        severity=Severity.CRITICAL,
                        confidence=Confidence.HIGH,
                        detection_basis=DetectionBasis.CONFIG_RULE,
                        snippet=raw.strip(),
                        matched_indicator="Compose service sets privileged: true",
                        remediation="Remove privileged: true and grant only minimal required Linux capabilities via cap_add.",
                        match_token=f"compose:privileged:{line_no}",
                    )
                )
                counter += 1
            elif "/var/run/docker.sock" in lower:
                findings.append(
                    build_finding(
                        counter=counter,
                        rule_id="CFG-002",
                        module=self.module,
                        title="Host Docker Socket Mounted into Container",
                        repo_file=rf,
                        line=line_no,
                        severity=Severity.CRITICAL,
                        confidence=Confidence.HIGH,
                        detection_basis=DetectionBasis.CONFIG_RULE,
                        snippet=raw.strip(),
                        matched_indicator="Mount of /var/run/docker.sock grants host-level container control",
                        remediation="Remove the docker.sock mount from application services.",
                        match_token="compose:docker_sock",
                    )
                )
                counter += 1
        return counter

    def _scan_github_workflow(self, rf: RepoFile, findings: list[Finding], counter: int) -> int:
        try:
            doc = yaml.safe_load(rf.content)
        except yaml.YAMLError:
            return counter
        if not isinstance(doc, dict):
            return counter

        # PyYAML parses unquoted `on:` as boolean True
        triggers = doc.get("on", doc.get(True))
        has_pr_target = False
        if isinstance(triggers, list) and "pull_request_target" in triggers:
            has_pr_target = True
        elif isinstance(triggers, dict) and "pull_request_target" in triggers:
            has_pr_target = True
        elif triggers == "pull_request_target":
            has_pr_target = True

        if has_pr_target:
            line_no = self._find_line(rf.content, "pull_request_target")
            findings.append(
                build_finding(
                    counter=counter,
                    rule_id="CFG-006",
                    module=self.module,
                    title="Risky GitHub Actions Trigger (pull_request_target)",
                    repo_file=rf,
                    line=line_no,
                    severity=Severity.HIGH,
                    confidence=Confidence.MEDIUM,
                    detection_basis=DetectionBasis.CONFIG_RULE,
                    snippet=self._line_at(rf.content, line_no),
                    matched_indicator="Workflow runs pull_request_target with repo write/secret access",
                    remediation="Use pull_request for untrusted PR code or avoid checking out PR head commits inside pull_request_target.",
                    match_token="gha:pull_request_target",
                )
            )
            counter += 1

        def _append_gha_injection(ln: int, text: str) -> None:
            nonlocal counter
            findings.append(
                build_finding(
                    counter=counter,
                    rule_id="CFG-006",
                    module=self.module,
                    title="Potential GitHub Actions Script Injection in run Step",
                    repo_file=rf,
                    line=ln,
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    detection_basis=DetectionBasis.CONFIG_RULE,
                    snippet=text,
                    matched_indicator="Untrusted github.event.* expression interpolated directly into shell command",
                    remediation="Bind github.event.* values to an intermediate env: variable and quote safely in shell.",
                    match_token=f"gha:script_inj:{ln}",
                )
            )
            counter += 1

        in_run_block = False
        run_block_indent = 0
        for line_no, raw in enumerate(rf.content.splitlines(), start=1):
            stripped = raw.strip()
            indent = len(raw) - len(raw.lstrip(" "))

            if in_run_block:
                if stripped and indent <= run_block_indent:
                    in_run_block = False
                elif _GHA_EXPR_IN_RUN_RE.search(raw):
                    _append_gha_injection(line_no, stripped)

            if stripped.startswith("uses:") or stripped.startswith("- uses:"):
                action_ref = stripped.split("uses:", 1)[1].strip().strip("'\"")
                if "@" in action_ref and not _SHA_PIN_RE.search(action_ref) and not action_ref.startswith("./"):
                    findings.append(
                        build_finding(
                            counter=counter,
                            rule_id="CFG-006",
                            module=self.module,
                            title=f"Unpinned GitHub Action Reference ({action_ref})",
                            repo_file=rf,
                            line=line_no,
                            severity=Severity.MEDIUM,
                            confidence=Confidence.HIGH,
                            detection_basis=DetectionBasis.CONFIG_RULE,
                            snippet=stripped,
                            matched_indicator="Action pinned to mutable tag/branch instead of full 40-char commit SHA",
                            remediation="Pin third-party GitHub Actions to an immutable full commit SHA.",
                            match_token=f"gha:unpinned:{action_ref}",
                        )
                    )
                    counter += 1

            run_key = stripped.startswith("run:") or stripped.startswith("- run:")
            if run_key:
                after_run = stripped.split("run:", 1)[1].strip()
                if after_run in ("|", "|-", ">", ">-"):
                    in_run_block = True
                    run_block_indent = indent
                elif _GHA_EXPR_IN_RUN_RE.search(after_run):
                    _append_gha_injection(line_no, stripped)

        return counter

    @staticmethod
    def _find_line(content: str, needle: str) -> int:
        lowered = needle.lower()
        for idx, line in enumerate(content.splitlines(), start=1):
            if lowered in line.lower():
                return idx
        return 1

    @staticmethod
    def _line_at(content: str, line_no: int) -> str:
        lines = content.splitlines()
        if 1 <= line_no <= len(lines):
            return lines[line_no - 1].strip()
        return ""
