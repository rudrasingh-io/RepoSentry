"""Application configuration and safety limits for RepoSentry."""

import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
PROJECT_ROOT = BASE_DIR.parent

DATA_DIR = BASE_DIR / "data"
ADVISORIES_PATH = DATA_DIR / "advisories.json"
POLICIES_DIR = DATA_DIR / "policies"
_DEFAULT_DB_PATH = (
    Path("/tmp/reposentry.db") if os.getenv("VERCEL") else (DATA_DIR / "reposentry.db")
)
DB_PATH = Path(os.getenv("REPOSENTRY_DB_PATH", str(_DEFAULT_DB_PATH)))
SAMPLE_REPOS_DIR = PROJECT_ROOT / "sample_repos"

# Safe ZIP / File ingestion limits
MAX_ZIP_BYTES = 10 * 1024 * 1024          # 10 MB compressed upload cap
MAX_EXTRACTED_BYTES = 25 * 1024 * 1024    # 25 MB uncompressed extraction cap
MAX_FILES = 500                           # Maximum files scanned per repository
MAX_SINGLE_FILE_BYTES = 1 * 1024 * 1024   # 1 MB per source/config file

IGNORED_DIRS = frozenset({
    ".git",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    ".pytest_cache",
    ".mypy_cache",
    "dist",
    "build",
    "vendor",
})
