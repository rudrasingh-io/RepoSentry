"""File context classification and safe text decoding helpers."""

from pathlib import PurePosixPath
from app.models.findings import FileContext

_TEST_MARKERS = ("test", "tests", "__tests__", "spec", "specs", "fixtures")
_DOCS_MARKERS = ("docs", "doc", "examples", "example", "samples")
_DOCS_EXTENSIONS = frozenset({".md", ".rst", ".txt"})
_CONFIG_FILENAMES = frozenset({
    "dockerfile",
    "docker-compose.yml",
    "docker-compose.yaml",
    "compose.yml",
    "compose.yaml",
    "nginx.conf",
    ".env",
    ".env.local",
    ".env.production",
    ".env.staging",
    ".env.development",
    ".env.example",
    "requirements.txt",
    "package.json",
})


def classify_file_context(rel_path: str) -> FileContext:
    """Determine the operational context of a repository file path."""
    norm = rel_path.replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    norm = norm.lstrip("/")
    parts = [p.lower() for p in PurePosixPath(norm).parts]
    filename = parts[-1] if parts else ""

    if len(parts) >= 3 and parts[0] == ".github" and parts[1] == "workflows":
        return FileContext.CI

    if any(part in _TEST_MARKERS for part in parts[:-1]) or (
        filename.startswith("test_")
        or filename.endswith("_test.py")
        or ".test." in filename
        or ".spec." in filename
    ):
        return FileContext.TEST

    if any(part in _DOCS_MARKERS for part in parts[:-1]) or (
        PurePosixPath(filename).suffix in _DOCS_EXTENSIONS
        and filename != "requirements.txt"
    ):
        return FileContext.DOCS

    if (
        filename in _CONFIG_FILENAMES
        or filename.startswith(".env")
        or filename.startswith("dockerfile")
        or filename.endswith((".pem", ".key"))
    ):
        return FileContext.DEPLOYMENT

    return FileContext.PRODUCTION


def decode_text_if_readable(raw_bytes: bytes) -> str | None:
    """Decode UTF-8/Latin-1 text files while rejecting binary payloads."""
    if not raw_bytes:
        return ""
    if b"\x00" in raw_bytes[:8192]:
        return None
    try:
        return raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        try:
            return raw_bytes.decode("latin-1")
        except UnicodeDecodeError:
            return None
