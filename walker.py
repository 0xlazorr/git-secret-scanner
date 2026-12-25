"""Working tree, staged index, and git history scanner with explicit diff FSM."""

from dataclasses import dataclass
from enum import Enum
import hashlib
import os
from pathlib import Path
import re
import subprocess
from typing import Iterable

from entropy import shannon_entropy
from rules import RULES, UUID_RE

IGNORED_DIRS = frozenset({".git", ".venv", "venv", "node_modules", "__pycache__"})
COMMIT_RE = re.compile(r"^commit ([0-9a-f]{40,64})$")
HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


class GitError(RuntimeError):
    """Raised when a git subprocess invocation fails."""


class DiffState(Enum):
    """Explicit parser states for unified git diffs."""

    EXPECT_HEADER = "expect_header"
    FILE_META = "file_meta"
    IN_HUNK = "in_hunk"


_DIFF_TRANSITIONS: dict[DiffState, frozenset[DiffState]] = {
    DiffState.EXPECT_HEADER: frozenset({DiffState.EXPECT_HEADER, DiffState.FILE_META}),
    DiffState.FILE_META: frozenset({DiffState.FILE_META, DiffState.IN_HUNK, DiffState.EXPECT_HEADER}),
    DiffState.IN_HUNK: frozenset({DiffState.IN_HUNK, DiffState.FILE_META}),
}


@dataclass
class Finding:
    rule: str
    file: str
    line_no: int
    commit: str | None
    secret_hash: str
    masked: str


def is_binary(path: Path) -> bool:
    """Return True if the first 1024 bytes contain a NUL byte."""
    try:
        with path.open("rb") as f:
            chunk = f.read(1024)
        return b"\x00" in chunk
    except OSError:
        return True


def mask_secret(secret: str) -> str:
    """Mask all but the first 4 characters so full secrets never appear in output."""
    if len(secret) <= 4:
        return "****"
    return secret[:4] + "*" * min(12, len(secret) - 4)


def hash_secret(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()


def is_git_repo(path: str | Path) -> bool:
    """Check whether path lies inside a git work tree/repository via git rev-parse."""
    target = Path(path)
    cwd = target if target.is_dir() else target.parent
    try:
        proc = subprocess.run(
            ["git", "-C", str(cwd), "rev-parse", "--git-dir"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
    except OSError:
        return False
    return proc.returncode == 0


def scan_line(
    line: str,
    file_path: str,
    line_no: int,
    commit: str | None = None,
    entropy_threshold: float = 4.2,
) -> list[Finding]:
    findings: list[Finding] = []
    seen_hashes: set[str] = set()

    for name, pattern in RULES:
        for match in pattern.finditer(line):
            if name == "Generic Secret Assignment":
                secret = match.group("quoted") or match.group("unquoted")
                if not secret:
                    continue
                if UUID_RE.match(secret):
                    continue
                if shannon_entropy(secret) < entropy_threshold:
                    continue
            else:
                secret = match.group(1) if match.lastindex else match.group(0)

            if name == "Private Key Header":
                # Include file, line number, and line context so allowlisting one PEM key
                # does not globally suppress all private keys of the same header type.
                secret_hash = hash_secret(f"{file_path}:{line_no}:{line.strip()}")
            else:
                secret_hash = hash_secret(secret)

            if secret_hash in seen_hashes:
                continue
            seen_hashes.add(secret_hash)

            findings.append(
                Finding(
                    rule=name,
                    file=file_path,
                    line_no=line_no,
                    commit=commit,
                    secret_hash=secret_hash,
                    masked=mask_secret(secret),
                )
            )
    return findings


def _scan_file_stream(path: Path, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    if path.is_symlink() or not path.is_file() or is_binary(path):
        return findings
    try:
        with path.open("r", encoding="utf-8", errors="ignore") as fh:
            for idx, raw_line in enumerate(fh, start=1):
                findings.extend(scan_line(raw_line.rstrip("\r\n"), rel, idx))
    except OSError:
        return findings
    return findings


def scan_working_tree(root: str | Path) -> list[Finding]:
    root_path = Path(root).resolve()
    if not root_path.exists():
        raise FileNotFoundError(f"Path not found: {root}")
    if root_path.is_file():
        return _scan_file_stream(root_path, root_path.name)

    findings: list[Finding] = []
    for dirpath, dirnames, filenames in os.walk(root_path):
        # Prune ignored directories relative to root_path without affecting ancestor names.
        dirnames[:] = sorted(
            d
            for d in dirnames
            if d not in IGNORED_DIRS and not (Path(dirpath) / d).is_symlink()
        )
        for fname in sorted(filenames):
            path = Path(dirpath) / fname
            rel_path = path.relative_to(root_path)
            if any(part in IGNORED_DIRS for part in rel_path.parts):
                continue
            findings.extend(_scan_file_stream(path, str(rel_path)))
    return findings


class DiffParserFSM:
    """Explicit FSM for parsing unified git diffs with strict hunk line accounting."""

    def __init__(self, default_commit: str | None = None) -> None:
        self._state = DiffState.EXPECT_HEADER
        self._current_commit: str | None = default_commit
        self._current_file: str | None = None
        self._line_no: int = 0
        self._remaining_old: int = 0
        self._remaining_new: int = 0
        self.findings: list[Finding] = []

    @property
    def state(self) -> DiffState:
        return self._state

    def _transition(self, target: DiffState) -> None:
        if target not in _DIFF_TRANSITIONS[self._state]:
            raise RuntimeError(
                f"Invalid diff parser transition: {self._state.value} -> {target.value}"
            )
        self._state = target

    def _set_file_from_plus_header(self, line: str) -> None:
        if line == "+++ /dev/null":
            self._current_file = None
        elif line.startswith("+++ b/"):
            self._current_file = line[6:]
        else:
            self._current_file = line[4:]

    def feed_line(self, raw_line: str) -> None:
        line = raw_line.rstrip("\r\n")

        if self._state is DiffState.IN_HUNK:
            if line.startswith("\\ "):
                return
            if line.startswith("+"):
                self._remaining_new -= 1
                self._line_no += 1
                if self._current_file is not None:
                    self.findings.extend(
                        scan_line(
                            line[1:],
                            self._current_file,
                            self._line_no,
                            commit=self._current_commit,
                        )
                    )
            elif line.startswith("-"):
                self._remaining_old -= 1
            elif line.startswith(" ") or line == "":
                self._remaining_old -= 1
                self._remaining_new -= 1
                self._line_no += 1
            else:
                # Unexpected non-hunk line terminates current hunk defensively.
                self._remaining_old = 0
                self._remaining_new = 0
                self._transition(DiffState.FILE_META)
                self._handle_non_hunk(line)
                return

            if self._remaining_old <= 0 and self._remaining_new <= 0:
                self._transition(DiffState.FILE_META)
            return

        self._handle_non_hunk(line)

    def _handle_non_hunk(self, line: str) -> None:
        commit_match = COMMIT_RE.match(line)
        if commit_match:
            self._current_commit = commit_match.group(1)
            self._current_file = None
            self._transition(DiffState.EXPECT_HEADER)
            return

        if line.startswith("diff --git "):
            self._current_file = None
            self._transition(DiffState.FILE_META)
            return

        if line.startswith("--- "):
            self._transition(DiffState.FILE_META)
            return

        if line.startswith("+++ "):
            self._transition(DiffState.FILE_META)
            self._set_file_from_plus_header(line)
            return

        if self._state is DiffState.FILE_META:
            hunk_match = HUNK_RE.match(line)
            if hunk_match:
                old_count = int(hunk_match.group(2)) if hunk_match.group(2) is not None else 1
                new_start = int(hunk_match.group(3))
                new_count = int(hunk_match.group(4)) if hunk_match.group(4) is not None else 1
                self._line_no = new_start - 1
                self._remaining_old = old_count
                self._remaining_new = new_count
                if old_count > 0 or new_count > 0:
                    self._transition(DiffState.IN_HUNK)


def _parse_unified_diff_stream(
    lines: Iterable[str], default_commit: str | None = None
) -> list[Finding]:
    fsm = DiffParserFSM(default_commit=default_commit)
    for raw_line in lines:
        fsm.feed_line(raw_line)
    return fsm.findings


def _stream_git_diff(
    repo: str | Path, git_args: list[str], default_commit: str | None = None
) -> list[Finding]:
    try:
        proc = subprocess.Popen(
            ["git", "-C", str(repo), "-c", "core.quotePath=false", *git_args],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            errors="ignore",
        )
    except OSError as exc:
        raise GitError(f"Failed to invoke git: {exc}") from exc

    err_text = ""
    try:
        assert proc.stdout is not None
        assert proc.stderr is not None
        findings = _parse_unified_diff_stream(proc.stdout, default_commit=default_commit)
        err_text = proc.stderr.read().strip()
    finally:
        if proc.stdout is not None:
            proc.stdout.close()
        if proc.stderr is not None:
            proc.stderr.close()
        rc = proc.wait()

    if rc != 0:
        raise GitError(err_text or f"git exited with status {rc}")
    return findings


def scan_git_history(repo: str | Path) -> list[Finding]:
    """Stream `git log -p --all` and inspect added lines across history."""
    return _stream_git_diff(
        repo,
        ["log", "-p", "--all", "--no-color", "--no-ext-diff", "--src-prefix=a/", "--dst-prefix=b/"],
    )


def scan_staged_changes(repo: str | Path) -> list[Finding]:
    """Stream `git diff --cached` to inspect staged lines for pre-commit hooks."""
    return _stream_git_diff(
        repo,
        ["diff", "--cached", "-p", "--no-color", "--no-ext-diff", "--src-prefix=a/", "--dst-prefix=b/"],
        default_commit="STAGED",
    )
