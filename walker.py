"""Working tree, staged index, and git history scanner."""

import hashlib
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

from entropy import shannon_entropy
from rules import RULES, UUID_RE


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


def scan_line(
    line: str,
    file_path: str,
    line_no: int,
    commit: str | None = None,
    entropy_threshold: float = 4.2,
) -> list[Finding]:
    findings: list[Finding] = []
    for name, pattern in RULES:
        for match in pattern.finditer(line):
            secret = match.group(1) if match.lastindex else match.group(0)
            if name == "Generic Secret Assignment":
                if UUID_RE.match(secret):
                    continue
                if shannon_entropy(secret) < entropy_threshold:
                    continue
            findings.append(
                Finding(
                    rule=name,
                    file=file_path,
                    line_no=line_no,
                    commit=commit,
                    secret_hash=hash_secret(secret),
                    masked=mask_secret(secret),
                )
            )
    return findings


def scan_working_tree(root: str | Path) -> list[Finding]:
    root_path = Path(root).resolve()
    findings: list[Finding] = []
    for path in root_path.rglob("*"):
        if ".git" in path.parts or path.is_symlink() or not path.is_file():
            continue
        if is_binary(path):
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        rel = str(path.relative_to(root_path))
        for idx, line in enumerate(text.splitlines(), start=1):
            findings.extend(scan_line(line, rel, idx))
    return findings


def _parse_unified_diff_stream(
    lines: Iterable[str], default_commit: str | None = None
) -> list[Finding]:
    findings: list[Finding] = []
    current_commit: str | None = default_commit
    current_file: str | None = None
    line_no = 0
    in_hunk = False

    for raw_line in lines:
        line = raw_line.rstrip("\r\n")
        if line.startswith("commit ") and len(line) >= 47:
            parts = line.split()
            if len(parts) == 2 and all(c in "0123456789abcdef" for c in parts[1]):
                current_commit = parts[1]
                in_hunk = False
                continue
        if line.startswith("diff --git "):
            in_hunk = False
            continue
        if line.startswith("+++ "):
            in_hunk = False
            if line == "+++ /dev/null":
                current_file = None
            elif line.startswith("+++ b/"):
                current_file = line[6:]
            else:
                current_file = line[4:]
            continue
        if line.startswith("@@ "):
            in_hunk = True
            try:
                plus_part = line.split("+")[1].split(" ")[0]
                line_no = int(plus_part.split(",")[0]) - 1
            except (IndexError, ValueError):
                line_no = 0
            continue

        if not in_hunk or current_file is None:
            continue

        if line.startswith("+"):
            line_no += 1
            findings.extend(scan_line(line[1:], current_file, line_no, commit=current_commit))
        elif line.startswith(" "):
            line_no += 1
        elif line.startswith("-"):
            pass

    return findings


def _stream_git_diff(repo: str | Path, git_args: list[str], default_commit: str | None = None) -> list[Finding]:
    proc = subprocess.Popen(
        ["git", "-C", str(repo), *git_args],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        errors="ignore",
    )
    try:
        assert proc.stdout is not None
        return _parse_unified_diff_stream(proc.stdout, default_commit=default_commit)
    finally:
        if proc.stdout is not None:
            proc.stdout.close()
        proc.wait()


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
