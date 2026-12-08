"""Strictly read-only, TOCTOU-hardened local repository reader for Aegis v0.6.

Security controls:
- Component-by-component directory descriptor traversal with O_NOFOLLOW | O_DIRECTORY
- Final file open with O_RDONLY | O_NOFOLLOW | O_NONBLOCK + fstat() S_ISREG check
  (prevents symlink-swap TOCTOU races and refuses FIFOs, sockets, and devices)
- Streaming chunked reads enforcing per-file and total-session byte caps during reads
- Non-overridable security denylist for secrets, keys, local DBs, and build dirs
- Zero write operations and zero subprocess/shell execution
"""
from dataclasses import dataclass
import errno
import fnmatch
import hashlib
import os
from pathlib import Path, PurePosixPath
import stat
import time
from typing import Protocol


class RepoAccessError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(message)


DEFAULT_DENIED_DIR_NAMES: frozenset[str] = frozenset(
    {
        ".git",
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        "dist",
        "build",
        ".dart_tool",
        ".gradle",
        "Pods",
    }
)

DEFAULT_DENIED_FILE_GLOBS: tuple[str, ...] = (
    ".env",
    ".env.*",
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
    "*.jks",
    "*.keystore",
    "id_rsa",
    "id_rsa.*",
    "id_ed25519",
    "id_ed25519.*",
    "*.sqlite",
    "*.sqlite3",
    "*.db",
    "*.db-wal",
    "*.db-shm",
    "*.pyc",
    "*.pyo",
    "*.so",
    "*.dylib",
    "*.dll",
    "*.exe",
    "*.zip",
    "*.tar",
    "*.gz",
    "*.png",
    "*.jpg",
    "*.jpeg",
    "*.gif",
    "*.webp",
    "*.pdf",
    "*.ico",
)

FORBIDDEN_ROOT_PATHS: frozenset[str] = frozenset(
    {
        "/",
        "/Users",
        "/home",
        "/etc",
        "/var",
        "/System",
        "/Library",
        "/usr",
        "/bin",
        "/sbin",
        "/tmp",
        "/private",
        "/private/etc",
        "/private/var",
    }
)


@dataclass(frozen=True)
class RepoLimits:
    max_files: int = 500
    max_file_bytes: int = 262_144  # 256 KB
    max_total_bytes: int = 10_485_760  # 10 MB
    read_timeout_seconds: float = 5.0


@dataclass(frozen=True)
class RepoFileEntry:
    relative_path: str
    size_bytes: int


class RepoAccessProvider(Protocol):
    """Strictly read-only repository access interface (local FS or future Local Repo Bridge)."""

    def list_files(self) -> list[RepoFileEntry]: ...
    def read_file(self, relative_path: str) -> str: ...
    def get_source_revision(self) -> str: ...


def validate_project_root_path(raw_path: str) -> Path:
    if not raw_path or not raw_path.strip():
        raise RepoAccessError("INVALID_PROJECT_PATH", "Project root path is required.")

    expanded = Path(raw_path.strip()).expanduser()
    if not expanded.exists():
        raise RepoAccessError("PROJECT_PATH_NOT_FOUND", "Project directory does not exist.")
    if expanded.is_symlink():
        raise RepoAccessError("SYMLINK_ROOT_DENIED", "Project root path cannot be a symlink.")
    if not expanded.is_dir():
        raise RepoAccessError("PROJECT_PATH_NOT_DIR", "Project root path must be a directory.")

    resolved = expanded.resolve(strict=True)
    resolved_str = str(resolved)
    home_str = str(Path.home().resolve())
    # Reject broad system/home roots, while allowing narrow subdirectories beneath $HOME or /Users
    if resolved_str in FORBIDDEN_ROOT_PATHS or resolved_str == home_str:
        raise RepoAccessError(
            "FORBIDDEN_PROJECT_ROOT",
            "Registering filesystem roots, system directories, or the home root itself is not allowed.",
        )
    return resolved


def _open_no_follow_under_root(root: Path, parts: tuple[str, ...]) -> int:
    """Traverse component-by-component with dir_fd + O_NOFOLLOW to prevent symlink-swap TOCTOU."""
    if not parts:
        raise RepoAccessError("INVALID_PATH", "Empty relative path.")

    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    o_directory = getattr(os, "O_DIRECTORY", 0)
    o_nonblock = getattr(os, "O_NONBLOCK", 0)

    try:
        dir_fd = os.open(str(root), os.O_RDONLY | o_directory | o_nofollow)
    except OSError as exc:
        raise RepoAccessError("ROOT_OPEN_FAILED", "Unable to open registered project root.") from exc

    try:
        for comp in parts[:-1]:
            try:
                next_fd = os.open(comp, os.O_RDONLY | o_directory | o_nofollow, dir_fd=dir_fd)
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.EMLINK):
                    raise RepoAccessError("SYMLINK_DENIED", "Symlinks are not permitted in repository paths.") from exc
                if exc.errno == errno.ENOENT:
                    raise RepoAccessError("FILE_NOT_FOUND", "Target path does not exist.") from exc
                raise RepoAccessError("PATH_OPEN_FAILED", "Unable to traverse directory component.") from exc
            os.close(dir_fd)
            dir_fd = next_fd

        leaf = parts[-1]
        try:
            file_fd = os.open(leaf, os.O_RDONLY | o_nofollow | o_nonblock, dir_fd=dir_fd)
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.EMLINK):
                raise RepoAccessError("SYMLINK_DENIED", "Symlinks are not permitted.") from exc
            if exc.errno == errno.ENOENT:
                raise RepoAccessError("FILE_NOT_FOUND", "File not found.") from exc
            if exc.errno in (errno.EACCES, errno.EPERM):
                raise RepoAccessError("FILE_UNREADABLE", "File is not readable.") from exc
            raise RepoAccessError("FILE_OPEN_FAILED", "Unable to open file safely.") from exc
        return file_fd
    finally:
        os.close(dir_fd)


class LocalRepoReader:
    """Sandboxed, strictly read-only, TOCTOU-hardened local repository reader."""

    def __init__(
        self,
        root_path: str | Path,
        *,
        extra_excluded_globs: list[str] | tuple[str, ...] = (),
        limits: RepoLimits | None = None,
    ) -> None:
        self._root = validate_project_root_path(str(root_path))
        self._extra_globs = tuple(g.strip() for g in extra_excluded_globs if g and g.strip())
        self._limits = limits or RepoLimits()
        self._bytes_read = 0

    @property
    def root(self) -> Path:
        return self._root

    @property
    def bytes_read(self) -> int:
        return self._bytes_read

    def _is_denied_path(self, rel_posix: str, name: str) -> bool:
        parts = rel_posix.split("/")
        if any(part in DEFAULT_DENIED_DIR_NAMES for part in parts[:-1]):
            return True
        if name in DEFAULT_DENIED_DIR_NAMES:
            return True
        lower_name = name.lower()
        lower_rel = rel_posix.lower()
        for pat in DEFAULT_DENIED_FILE_GLOBS:
            if fnmatch.fnmatch(lower_name, pat) or fnmatch.fnmatch(lower_rel, pat):
                return True
        for pat in self._extra_globs:
            if fnmatch.fnmatch(name, pat) or fnmatch.fnmatch(rel_posix, pat):
                return True
        return False

    def _validate_relative_parts(self, relative_path: str) -> tuple[str, tuple[str, ...]]:
        if not relative_path or "\x00" in relative_path:
            raise RepoAccessError("INVALID_PATH", "Invalid relative path.")
        if relative_path.startswith("/") or relative_path.startswith("\\"):
            raise RepoAccessError("ABSOLUTE_PATH_DENIED", "Absolute paths are not allowed.")
        normalized_slashes = relative_path.replace("\\", "/")
        pure = PurePosixPath(normalized_slashes)
        parts = pure.parts
        if not parts or any(p in ("", ".", "..") for p in parts):
            raise RepoAccessError("PATH_ESCAPE_DENIED", "Path traversal segments are not allowed.")
        rel_posix = "/".join(parts)
        if self._is_denied_path(rel_posix, parts[-1]):
            raise RepoAccessError("FILE_EXCLUDED", f"Access to excluded file is denied: {rel_posix}")
        return rel_posix, parts

    def list_files(self) -> list[RepoFileEntry]:
        entries: list[RepoFileEntry] = []
        for dirpath, dirnames, filenames in os.walk(self._root, followlinks=False):
            kept_dirs = []
            for d in sorted(dirnames):
                if d in DEFAULT_DENIED_DIR_NAMES:
                    continue
                full_d = Path(dirpath) / d
                if full_d.is_symlink():
                    continue
                kept_dirs.append(d)
            dirnames[:] = kept_dirs

            for fname in sorted(filenames):
                full_f = Path(dirpath) / fname
                try:
                    st = os.lstat(full_f)
                except OSError:
                    continue
                if not stat.S_ISREG(st.st_mode):
                    continue
                rel_posix = full_f.relative_to(self._root).as_posix()
                if self._is_denied_path(rel_posix, fname):
                    continue
                if st.st_size > self._limits.max_file_bytes:
                    continue
                entries.append(RepoFileEntry(relative_path=rel_posix, size_bytes=st.st_size))
                if len(entries) >= self._limits.max_files:
                    return entries
        return entries

    def read_file(self, relative_path: str) -> str:
        _, parts = self._validate_relative_parts(relative_path)
        fd = _open_no_follow_under_root(self._root, parts)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise RepoAccessError("SPECIAL_FILE_DENIED", "Only regular files may be read.")
            if st.st_size > self._limits.max_file_bytes:
                raise RepoAccessError("FILE_TOO_LARGE", f"File exceeds {self._limits.max_file_bytes} byte limit.")

            chunks: list[bytes] = []
            file_bytes = 0
            deadline = time.monotonic() + self._limits.read_timeout_seconds

            while True:
                if time.monotonic() > deadline:
                    raise RepoAccessError("READ_TIMEOUT", "File read exceeded timeout.")
                chunk = os.read(fd, 16_384)
                if not chunk:
                    break
                file_bytes += len(chunk)
                if file_bytes > self._limits.max_file_bytes:
                    raise RepoAccessError("FILE_TOO_LARGE", f"File exceeds {self._limits.max_file_bytes} byte limit.")
                if self._bytes_read + file_bytes > self._limits.max_total_bytes:
                    raise RepoAccessError("SESSION_BYTE_LIMIT_EXCEEDED", "Audit total byte budget exceeded.")
                chunks.append(chunk)

            raw = b"".join(chunks)
            if b"\x00" in raw[:4096]:
                raise RepoAccessError("BINARY_FILE_DENIED", "Binary files cannot be read by Aegis.")

            self._bytes_read += len(raw)
            return raw.decode("utf-8", errors="replace")
        finally:
            os.close(fd)

    def _read_small_git_meta(self, parts: tuple[str, ...], max_bytes: int = 256) -> str | None:
        """Bounded, O_NOFOLLOW read for .git/HEAD or ref file only (never exposes config/hooks/objects)."""
        try:
            fd = _open_no_follow_under_root(self._root, parts)
        except RepoAccessError:
            return None
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes:
                return None
            return os.read(fd, max_bytes).decode("utf-8", errors="ignore").strip()
        except OSError:
            return None
        finally:
            os.close(fd)

    def get_source_revision(self) -> str:
        """Determine source revision without executing any shell or git binary."""
        head_text = self._read_small_git_meta((".git", "HEAD"), max_bytes=256)
        if head_text:
            if head_text.startswith("ref:"):
                ref_rel = head_text.split(":", 1)[1].strip()
                ref_parts = PurePosixPath(ref_rel).parts
                if ref_parts and ref_parts[0] == "refs" and all(p not in ("", ".", "..") for p in ref_parts):
                    sha = self._read_small_git_meta((".git",) + ref_parts, max_bytes=128)
                    if sha and len(sha) >= 7:
                        return sha[:40]
            elif len(head_text) >= 7 and all(c in "0123456789abcdefABCDEF" for c in head_text[:7]):
                return head_text[:40]

        h = hashlib.sha256()
        for entry in self.list_files()[:200]:
            h.update(f"{entry.relative_path}:{entry.size_bytes}\n".encode("utf-8"))
        return f"tree:{h.hexdigest()[:16]}"
