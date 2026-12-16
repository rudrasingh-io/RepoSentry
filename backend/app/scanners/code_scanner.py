"""Static Python AST source code security scanner (CODE-001 through CODE-006).

Parses uploaded Python files with ast.parse() only; never imports or executes code.
"""

import ast
from pathlib import PurePosixPath
import re

from app.ingestion.zip_guard import RepoFile
from app.models.findings import Confidence, DetectionBasis, Finding, ModuleType, Severity
from app.scanners.base import BaseScanner, build_finding, sha256_hex

_JS_EXTENSIONS = frozenset({".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"})
_JS_EVAL_RE = re.compile(r"(?<![.\w])(?:eval|new\s+Function)\s*\(")
_JS_CHILD_PROC_RE = re.compile(r"""(?:require\(\s*['"](?:node:)?child_process['"]\s*\)|from\s+['"](?:node:)?child_process['"])""")
_JS_EXEC_RE = re.compile(r"(?:child_process\.)?(?<![.\w])exec(?:Sync)?\s*\(|(?:\bspawn(?:Sync)?\s*\([^)]*shell\s*:\s*true)")
_JS_SQLI_RE = re.compile(r"\.(?:query|execute)\s*\(\s*`[^`]*(?:SELECT|INSERT|UPDATE|DELETE)\b[^`]*\$\{[^}]+\}", re.IGNORECASE)
_JS_XSS_RE = re.compile(r"\bdangerouslySetInnerHTML\b|\.innerHTML\s*=|\bdocument\.write\s*\(")
_JS_TLS_RE = re.compile(r"rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0")


def _dotted_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _dotted_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return ""


def _kw_value(call: ast.Call, name: str) -> ast.AST | None:
    for kw in call.keywords:
        if kw.arg == name:
            return kw.value
    return None


def _is_constant_true(node: ast.AST | None) -> bool:
    return isinstance(node, ast.Constant) and node.value is True


def _is_constant_false(node: ast.AST | None) -> bool:
    return isinstance(node, ast.Constant) and node.value is False


def _is_dynamic_sql_expr(node: ast.AST) -> bool:
    if isinstance(node, ast.JoinedStr):
        return True
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return True
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        return True
    return False


class _PythonSecurityVisitor(ast.NodeVisitor):
    def __init__(self, repo_file: RepoFile, lines: list[str], start_counter: int) -> None:
        self.repo_file = repo_file
        self.lines = lines
        self.counter = start_counter
        self.findings: list[Finding] = []
        self.aliases: dict[str, str] = {}
        self.dynamic_sql_vars: set[str] = set()

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            bound = alias.asname or alias.name
            self.aliases[bound] = alias.name
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        mod = node.module or ""
        for alias in node.names:
            bound = alias.asname or alias.name
            self.aliases[bound] = f"{mod}.{alias.name}" if mod else alias.name
        self.generic_visit(node)

    def visit_Assign(self, node: ast.Assign) -> None:
        if _is_dynamic_sql_expr(node.value):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    self.dynamic_sql_vars.add(target.id)
        self.generic_visit(node)

    def visit_AugAssign(self, node: ast.AugAssign) -> None:
        if isinstance(node.target, ast.Name) and isinstance(node.op, ast.Add):
            self.dynamic_sql_vars.add(node.target.id)
        self.generic_visit(node)

    def _resolve_fn(self, node: ast.AST) -> str:
        raw = _dotted_name(node)
        if not raw:
            return ""
        parts = raw.split(".", 1)
        if parts[0] in self.aliases:
            mapped = self.aliases[parts[0]]
            return f"{mapped}.{parts[1]}" if len(parts) > 1 else mapped
        return raw

    def _snippet(self, lineno: int) -> str:
        if 1 <= lineno <= len(self.lines):
            return self.lines[lineno - 1].strip()
        return ""

    def _add(
        self,
        *,
        rule_id: str,
        title: str,
        node: ast.AST,
        severity: Severity,
        confidence: Confidence,
        indicator: str,
        remediation: str,
        match_token: str,
    ) -> None:
        lineno = getattr(node, "lineno", 1)
        col = getattr(node, "col_offset", 0) + 1
        snippet = self._snippet(lineno)
        self.findings.append(
            build_finding(
                counter=self.counter,
                rule_id=rule_id,
                module=ModuleType.CODE,
                title=title,
                repo_file=self.repo_file,
                line=lineno,
                column=col,
                severity=severity,
                confidence=confidence,
                detection_basis=DetectionBasis.AST_PATTERN,
                snippet=snippet,
                matched_indicator=indicator,
                remediation=remediation,
                match_token=match_token,
                fingerprint_sha256=sha256_hex(f"{rule_id}:{self.repo_file.rel_path}:{snippet}"),
            )
        )
        self.counter += 1

    def visit_Call(self, node: ast.Call) -> None:
        fn_name = self._resolve_fn(node.func)

        # CODE-001: eval / exec
        if fn_name in ("eval", "exec"):
            self._add(
                rule_id="CODE-001",
                title=f"Unsafe Dynamic Code Execution ({fn_name})",
                node=node,
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                indicator=f"Direct AST call to '{fn_name}()'",
                remediation=f"Replace '{fn_name}()' with safe data parsing (e.g., ast.literal_eval or json.loads) and explicit dispatch tables.",
                match_token=f"{fn_name}:{sha256_hex(self._snippet(node.lineno))[:10]}",
            )

        # CODE-002: Unsafe deserialization
        elif fn_name in ("pickle.loads", "pickle.load", "marshal.loads", "cPickle.loads"):
            self._add(
                rule_id="CODE-002",
                title=f"Unsafe Binary Deserialization ({fn_name})",
                node=node,
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                indicator=f"Deserialization call '{fn_name}()' can execute arbitrary code on untrusted payloads",
                remediation="Use JSON or schema-validated serialization (Pydantic/protobuf) instead of pickle/marshal for untrusted input.",
                match_token=f"{fn_name}:{sha256_hex(self._snippet(node.lineno))[:10]}",
            )
        elif fn_name in ("yaml.load", "yaml.unsafe_load", "yaml.full_load"):
            loader_arg = _kw_value(node, "Loader")
            loader_name = self._resolve_fn(loader_arg) if loader_arg else ""
            if fn_name != "yaml.load" or loader_name not in ("yaml.SafeLoader", "SafeLoader", "yaml.CSafeLoader", "CSafeLoader"):
                self._add(
                    rule_id="CODE-002",
                    title=f"Unsafe YAML Deserialization ({fn_name})",
                    node=node,
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    indicator=f"'{fn_name}()' invoked without SafeLoader",
                    remediation="Replace with yaml.safe_load() or pass Loader=yaml.SafeLoader.",
                    match_token=f"yaml:{sha256_hex(self._snippet(node.lineno))[:10]}",
                )

        # CODE-003: Dangerous subprocess / os.system
        elif fn_name in (
            "subprocess.run",
            "subprocess.Popen",
            "subprocess.call",
            "subprocess.check_output",
            "subprocess.check_call",
        ):
            if _is_constant_true(_kw_value(node, "shell")):
                self._add(
                    rule_id="CODE-003",
                    title=f"Shell Injection Risk ({fn_name} with shell=True)",
                    node=node,
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    indicator=f"'{fn_name}' invoked with shell=True",
                    remediation="Pass an explicit argument list (e.g., ['cmd', arg]) with shell=False.",
                    match_token=f"subproc:{sha256_hex(self._snippet(node.lineno))[:10]}",
                )
        elif fn_name == "os.system":
            self._add(
                rule_id="CODE-003",
                title="Unsafe OS Shell Invocation (os.system)",
                node=node,
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                indicator="Call to os.system() invokes subshell",
                remediation="Use subprocess.run([...], shell=False) with strict argument validation.",
                match_token=f"ossystem:{sha256_hex(self._snippet(node.lineno))[:10]}",
            )

        # CODE-004: Potential SQL Injection (inline dynamic SQL OR tainted variable passed unparameterized)
        elif isinstance(node.func, ast.Attribute) and node.func.attr in ("execute", "executemany", "raw"):
            if node.args and (
                _is_dynamic_sql_expr(node.args[0])
                or (
                    isinstance(node.args[0], ast.Name)
                    and node.args[0].id in self.dynamic_sql_vars
                    and len(node.args) == 1
                    and not node.keywords
                )
            ):
                self._add(
                    rule_id="CODE-004",
                    title="Potential SQL Injection via Dynamic Query Construction",
                    node=node,
                    severity=Severity.CRITICAL,
                    confidence=Confidence.MEDIUM,
                    indicator=f"'.{node.func.attr}()' receives dynamically formatted/concatenated SQL string",
                    remediation="Use parameterized queries/bind parameters (e.g., cursor.execute('SELECT ... WHERE id = ?', (user_id,))).",
                    match_token=f"sqli:{sha256_hex(self._snippet(node.lineno))[:10]}",
                )

        # CODE-005: Weak cryptographic hashes
        elif fn_name in ("hashlib.md5", "hashlib.sha1"):
            used_for_sec = _kw_value(node, "usedforsecurity")
            if not _is_constant_false(used_for_sec):
                self._add(
                    rule_id="CODE-005",
                    title=f"Weak Cryptographic Hash ({fn_name})",
                    node=node,
                    severity=Severity.MEDIUM,
                    confidence=Confidence.MEDIUM,
                    indicator=f"'{fn_name}()' used without usedforsecurity=False",
                    remediation="Use SHA-256+ for integrity checks or Argon2/bcrypt/scrypt for password hashing.",
                    match_token=f"{fn_name}:{sha256_hex(self._snippet(node.lineno))[:10]}",
                )

        # CODE-006: Disabled TLS verification or 0.0.0.0 bind
        elif fn_name.startswith(("requests.", "httpx.")) and _is_constant_false(_kw_value(node, "verify")):
            self._add(
                rule_id="CODE-006",
                title="TLS Certificate Verification Disabled (verify=False)",
                node=node,
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                indicator=f"'{fn_name}()' disables TLS certificate verification",
                remediation="Remove verify=False and configure proper CA certificates.",
                match_token=f"tls:{sha256_hex(self._snippet(node.lineno))[:10]}",
            )
        elif fn_name.endswith(".run"):
            host_arg = _kw_value(node, "host")
            if isinstance(host_arg, ast.Constant) and host_arg.value == "0.0.0.0":
                self._add(
                    rule_id="CODE-006",
                    title="Application Bound to All Network Interfaces (0.0.0.0)",
                    node=node,
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    indicator=f"'{fn_name}(host=\"0.0.0.0\")' exposes server on all interfaces",
                    remediation="Bind to 127.0.0.1 locally or front with a properly hardened reverse proxy in production.",
                    match_token=f"bind0000:{sha256_hex(self._snippet(node.lineno))[:10]}",
                )

        # CODE-007: Jinja2 autoescape=False XSS risk
        if _is_constant_false(_kw_value(node, "autoescape")):
            self._add(
                rule_id="CODE-007",
                title="Template Autoescaping Explicitly Disabled (XSS Risk)",
                node=node,
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                indicator=f"'{fn_name or 'call'}(autoescape=False)' disables HTML output escaping",
                remediation="Enable autoescape=True (or select_autoescape()) when rendering HTML templates.",
                match_token=f"xss_autoescape:{sha256_hex(self._snippet(node.lineno))[:10]}",
            )

        self.generic_visit(node)


class SourceCodeScanner(BaseScanner):
    """Static Python AST and JavaScript/TypeScript vulnerability scanner."""

    module = ModuleType.CODE

    def scan(self, files: list[RepoFile], start_counter: int = 1) -> list[Finding]:
        findings: list[Finding] = []
        counter = start_counter

        for rf in files:
            lower_path = rf.rel_path.lower()
            suffix = PurePosixPath(lower_path).suffix
            if suffix == ".py":
                try:
                    tree = ast.parse(rf.content, filename=rf.rel_path)
                except SyntaxError:
                    continue

                visitor = _PythonSecurityVisitor(rf, rf.content.splitlines(), counter)
                visitor.visit(tree)
                findings.extend(visitor.findings)
                counter = visitor.counter
            elif suffix in _JS_EXTENSIONS and not lower_path.endswith(".d.ts"):
                counter = self._scan_js_ts(rf, findings, counter)

        return findings

    def _scan_js_ts(self, rf: RepoFile, findings: list[Finding], counter: int) -> int:
        has_child_process = bool(_JS_CHILD_PROC_RE.search(rf.content))

        for line_no, raw in enumerate(rf.content.splitlines(), start=1):
            stripped = raw.strip()
            if not stripped or stripped.startswith(("//", "/*", "*")):
                continue

            if _JS_EVAL_RE.search(stripped):
                findings.append(
                    build_finding(
                        counter=counter,
                        rule_id="CODE-001",
                        module=self.module,
                        title="Unsafe JS/TS Dynamic Code Execution",
                        repo_file=rf,
                        line=line_no,
                        severity=Severity.HIGH,
                        confidence=Confidence.HIGH,
                        detection_basis=DetectionBasis.STATIC_REGEX,
                        snippet=stripped,
                        matched_indicator="Call to eval() or new Function() executes arbitrary strings",
                        remediation="Replace eval()/new Function() with JSON.parse() or explicit lookup tables.",
                        match_token=f"js_eval:{sha256_hex(stripped)[:10]}",
                    )
                )
                counter += 1

            if has_child_process and _JS_EXEC_RE.search(stripped):
                findings.append(
                    build_finding(
                        counter=counter,
                        rule_id="CODE-003",
                        module=self.module,
                        title="JS/TS Shell Command Injection Risk (child_process)",
                        repo_file=rf,
                        line=line_no,
                        severity=Severity.HIGH,
                        confidence=Confidence.HIGH,
                        detection_basis=DetectionBasis.STATIC_REGEX,
                        snippet=stripped,
                        matched_indicator="child_process exec/execSync or shell: true executes via shell",
                        remediation="Use execFile/spawn with an argument array and shell: false.",
                        match_token=f"js_cmd:{sha256_hex(stripped)[:10]}",
                    )
                )
                counter += 1

            if _JS_SQLI_RE.search(stripped):
                findings.append(
                    build_finding(
                        counter=counter,
                        rule_id="CODE-004",
                        module=self.module,
                        title="Potential JS/TS SQL Injection via Template Interpolation",
                        repo_file=rf,
                        line=line_no,
                        severity=Severity.CRITICAL,
                        confidence=Confidence.MEDIUM,
                        detection_basis=DetectionBasis.STATIC_REGEX,
                        snippet=stripped,
                        matched_indicator="Template literal SQL query embeds ${...} interpolation",
                        remediation="Use parameterized query placeholders ($1, ?) instead of template interpolation.",
                        match_token=f"js_sqli:{sha256_hex(stripped)[:10]}",
                    )
                )
                counter += 1

            if _JS_XSS_RE.search(stripped):
                findings.append(
                    build_finding(
                        counter=counter,
                        rule_id="CODE-007",
                        module=self.module,
                        title="DOM/React XSS Sink (Unescaped HTML Injection)",
                        repo_file=rf,
                        line=line_no,
                        severity=Severity.HIGH,
                        confidence=Confidence.MEDIUM,
                        detection_basis=DetectionBasis.STATIC_REGEX,
                        snippet=stripped,
                        matched_indicator="Unsafe HTML injection sink (dangerouslySetInnerHTML / innerHTML / document.write)",
                        remediation="Render escaped text nodes or sanitize HTML with DOMPurify before rendering.",
                        match_token=f"js_xss:{sha256_hex(stripped)[:10]}",
                    )
                )
                counter += 1

            if _JS_TLS_RE.search(stripped):
                findings.append(
                    build_finding(
                        counter=counter,
                        rule_id="CODE-006",
                        module=self.module,
                        title="JS/TS TLS Verification Disabled",
                        repo_file=rf,
                        line=line_no,
                        severity=Severity.HIGH,
                        confidence=Confidence.HIGH,
                        detection_basis=DetectionBasis.STATIC_REGEX,
                        snippet=stripped,
                        matched_indicator="TLS certificate verification disabled (rejectUnauthorized: false / NODE_TLS_REJECT_UNAUTHORIZED=0)",
                        remediation="Remove TLS bypass flags and configure trusted CA certificates.",
                        match_token=f"js_tls:{sha256_hex(stripped)[:10]}",
                    )
                )
                counter += 1

        return counter
