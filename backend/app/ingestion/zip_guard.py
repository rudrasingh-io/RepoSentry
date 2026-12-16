"""Safe ZIP archive ingestion and local sample-repository loader.

Never executes uploaded code. Protects against Zip-Slip path traversal,
symlinks, oversized archives, high-ratio zip bombs, and guarantees temporary
directory cleanup.
"""

from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import io
from pathlib import Path, PurePosixPath
import stat
import tempfile
from typing import Iterator
import zipfile

from app.config import (
    IGNORED_DIRS,
    MAX_EXTRACTED_BYTES,
    MAX_FILES,
    MAX_SINGLE_FILE_BYTES,
    MAX_ZIP_BYTES,
)
from app.ingestion.file_classifier import classify_file_context, decode_text_if_readable
from app.models.findings import FileContext


class ZipSecurityError(Exception):
    """Raised when an uploaded ZIP violates safety or size policies."""

    def __init__(self, error_code: str, detail: str) -> None:
        super().__init__(detail)
        self.error_code = error_code
        self.detail = detail


@dataclass(frozen=True)
class RepoFile:
    """In-memory representation of a validated text file from a repository."""

    rel_path: str
    content: str
    context: FileContext
    size_bytes: int
    sha256: str


@dataclass(frozen=True)
class LoadedRepository:
    """Validated repository snapshot ready for static analysis."""

    files: list[RepoFile]
    skipped_files: list[str]
    repo_digest_sha256: str


def _validate_member_path(raw_name: str) -> PurePosixPath:
    """Validate that a ZIP entry path is strictly relative and free of traversal."""
    if "\x00" in raw_name:
        raise ZipSecurityError("ZIP_PATH_TRAVERSAL", f"Null byte in path: {raw_name!r}")

    normalized = raw_name.replace("\\", "/")
    if normalized.startswith("/") or (len(normalized) >= 2 and normalized[1] == ":"):
        raise ZipSecurityError(
            "ZIP_PATH_TRAVERSAL",
            f"Absolute path rejected in archive: {raw_name}",
        )

    pure_path = PurePosixPath(normalized)
    if ".." in pure_path.parts:
        raise ZipSecurityError(
            "ZIP_PATH_TRAVERSAL",
            f"Path traversal ('..') rejected in archive: {raw_name}",
        )

    clean_parts = [p for p in pure_path.parts if p not in (".", "")]
    if not clean_parts:
        raise ZipSecurityError("INVALID_ZIP", f"Empty archive entry path: {raw_name!r}")

    return PurePosixPath(*clean_parts)


def _is_symlink(info: zipfile.ZipInfo) -> bool:
    mode = (info.external_attr >> 16) & 0o170000
    return stat.S_ISLNK(mode)


def _is_ignored_path(parts: tuple[str, ...]) -> bool:
    filename = parts[-1].lower() if parts else ""
    if filename == "sarif.json" or filename.endswith((".sarif", ".map", ".min.js", ".min.css")):
        return True
    return any(part in IGNORED_DIRS for part in parts[:-1])


def _strip_single_root_folder(paths: list[str]) -> list[str]:
    """Strip common top-level wrapper folder (common in GitHub/OS zip exports)."""
    if not paths:
        return paths
    split_parts = [PurePosixPath(p).parts for p in paths]
    if all(len(parts) > 1 for parts in split_parts):
        first_dirs = {parts[0] for parts in split_parts}
        if len(first_dirs) == 1:
            return [str(PurePosixPath(*parts[1:])) for parts in split_parts]
    return paths


def _compute_repo_digest(files: list[RepoFile]) -> str:
    hasher = hashlib.sha256()
    for rf in sorted(files, key=lambda f: f.rel_path):
        hasher.update(rf.rel_path.encode("utf-8"))
        hasher.update(b"\x00")
        hasher.update(rf.sha256.encode("utf-8"))
        hasher.update(b"\n")
    return hasher.hexdigest()


@contextmanager
def safe_extract_zip(zip_bytes: bytes, *, skip_symlinks: bool = False) -> Iterator[LoadedRepository]:
    """Safely inspect, extract to a temporary directory, load text files, and clean up."""
    if len(zip_bytes) > MAX_ZIP_BYTES:
        raise ZipSecurityError(
            "ZIP_SIZE_EXCEEDED",
            f"Uploaded ZIP ({len(zip_bytes)} bytes) exceeds {MAX_ZIP_BYTES} byte limit.",
        )

    if not zip_bytes:
        raise ZipSecurityError("INVALID_ZIP", "Uploaded ZIP file is empty.")

    try:
        zf = zipfile.ZipFile(io.BytesIO(zip_bytes), mode="r")
    except zipfile.BadZipFile as exc:
        raise ZipSecurityError("INVALID_ZIP", f"Invalid ZIP archive: {exc}") from exc

    with zf, tempfile.TemporaryDirectory(prefix="reposentry_") as tmp_dir:
        tmp_root = Path(tmp_dir).resolve()
        candidate_entries: list[tuple[zipfile.ZipInfo, PurePosixPath]] = []
        skipped: list[str] = []

        for info in zf.infolist():
            if _is_symlink(info):
                if skip_symlinks:
                    skipped.append(f"{info.filename} (symlink skipped)")
                    continue
                raise ZipSecurityError(
                    "ZIP_SYMLINK_REJECTED",
                    f"Symbolic link rejected in archive: {info.filename}",
                )
            if info.is_dir():
                continue

            rel_pure = _validate_member_path(info.filename)
            if _is_ignored_path(rel_pure.parts):
                skipped.append(f"{rel_pure.as_posix()} (ignored directory)")
                continue

            if len(candidate_entries) >= MAX_FILES:
                raise ZipSecurityError(
                    "ZIP_FILE_COUNT_EXCEEDED",
                    f"Archive exceeds maximum allowed file count of {MAX_FILES}.",
                )

            if info.file_size > MAX_SINGLE_FILE_BYTES:
                skipped.append(
                    f"{rel_pure.as_posix()} (exceeds {MAX_SINGLE_FILE_BYTES} byte per-file limit)"
                )
                continue

            candidate_entries.append((info, rel_pure))

        if not candidate_entries and not skipped:
            raise ZipSecurityError(
                "ZIP_EMPTY",
                "Uploaded ZIP archive contains no scannable files.",
            )

        total_extracted = 0
        raw_records: list[tuple[str, bytes]] = []

        for info, rel_pure in candidate_entries:
            dest_path = (tmp_root / rel_pure.as_posix()).resolve()
            if not dest_path.is_relative_to(tmp_root):
                raise ZipSecurityError(
                    "ZIP_PATH_TRAVERSAL",
                    f"Resolved path escaped sandbox root: {info.filename}",
                )

            dest_path.parent.mkdir(parents=True, exist_ok=True)
            entry_buf = bytearray()
            with zf.open(info, mode="r") as src, dest_path.open("wb") as dst:
                while True:
                    chunk = src.read(65536)
                    if not chunk:
                        break
                    total_extracted += len(chunk)
                    if total_extracted > MAX_EXTRACTED_BYTES:
                        raise ZipSecurityError(
                            "ZIP_BOMB_DETECTED",
                            f"Total uncompressed data exceeded {MAX_EXTRACTED_BYTES} byte limit.",
                        )
                    if len(entry_buf) + len(chunk) > MAX_SINGLE_FILE_BYTES:
                        raise ZipSecurityError(
                            "ZIP_BOMB_DETECTED",
                            f"File {rel_pure.as_posix()} exceeded {MAX_SINGLE_FILE_BYTES} byte actual limit.",
                        )
                    entry_buf.extend(chunk)
                    dst.write(chunk)

            raw_records.append((rel_pure.as_posix(), bytes(entry_buf)))

        stripped_paths = _strip_single_root_folder([p for p, _ in raw_records])
        repo_files: list[RepoFile] = []

        for rel_path, content_bytes in zip(stripped_paths, [b for _, b in raw_records]):
            decoded = decode_text_if_readable(content_bytes)
            if decoded is None:
                skipped.append(f"{rel_path} (binary file)")
                continue
            repo_files.append(
                RepoFile(
                    rel_path=rel_path,
                    content=decoded,
                    context=classify_file_context(rel_path),
                    size_bytes=len(content_bytes),
                    sha256=hashlib.sha256(content_bytes).hexdigest(),
                )
            )

        digest = _compute_repo_digest(repo_files)
        yield LoadedRepository(
            files=repo_files,
            skipped_files=skipped,
            repo_digest_sha256=digest,
        )


def load_local_directory(root_dir: Path) -> LoadedRepository:
    """Load a local sample repository directory with the same read-only limits."""
    root_resolved = root_dir.resolve()
    if not root_resolved.is_dir():
        raise ZipSecurityError("SAMPLE_NOT_FOUND", f"Directory not found: {root_dir}")

    repo_files: list[RepoFile] = []
    skipped: list[str] = []
    total_bytes = 0

    for path in sorted(root_resolved.rglob("*")):
        if path.is_symlink():
            skipped.append(f"{path.name} (symlink skipped)")
            continue
        if not path.is_file():
            continue

        rel_posix = path.relative_to(root_resolved).as_posix()
        parts = PurePosixPath(rel_posix).parts
        if _is_ignored_path(parts):
            continue

        if len(repo_files) >= MAX_FILES:
            raise ZipSecurityError(
                "ZIP_FILE_COUNT_EXCEEDED",
                f"Repository exceeds {MAX_FILES} file limit.",
            )

        raw_bytes = path.read_bytes()
        if len(raw_bytes) > MAX_SINGLE_FILE_BYTES:
            skipped.append(f"{rel_posix} (exceeds per-file limit)")
            continue

        total_bytes += len(raw_bytes)
        if total_bytes > MAX_EXTRACTED_BYTES:
            raise ZipSecurityError(
                "ZIP_BOMB_DETECTED",
                f"Repository exceeds {MAX_EXTRACTED_BYTES} total byte limit.",
            )

        decoded = decode_text_if_readable(raw_bytes)
        if decoded is None:
            skipped.append(f"{rel_posix} (binary file)")
            continue

        repo_files.append(
            RepoFile(
                rel_path=rel_posix,
                content=decoded,
                context=classify_file_context(rel_posix),
                size_bytes=len(raw_bytes),
                sha256=hashlib.sha256(raw_bytes).hexdigest(),
            )
        )

    return LoadedRepository(
        files=repo_files,
        skipped_files=skipped,
        repo_digest_sha256=_compute_repo_digest(repo_files),
    )
