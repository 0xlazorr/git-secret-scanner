"""Tests for Git Secret Scanner."""

import base64
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from cli import main as cli_main
from entropy import shannon_entropy
from report import deduplicate_and_filter
from walker import (
    DiffParserFSM,
    DiffState,
    Finding,
    GitError,
    _parse_unified_diff_stream,
    hash_secret,
    scan_git_history,
    scan_line,
    scan_staged_changes,
    scan_working_tree,
)


def _init_repo(path: Path) -> None:
    subprocess.run(["git", "init", str(path)], check=True, stdout=subprocess.DEVNULL)
    subprocess.run(["git", "-C", str(path), "config", "user.email", "test@example.com"], check=True)
    subprocess.run(["git", "-C", str(path), "config", "user.name", "Test User"], check=True)


def test_shannon_entropy_separation():
    low = shannon_entropy("aaaaaaaa")
    mid = shannon_entropy("The quick brown fox jumps over the lazy dog")
    high = shannon_entropy(base64.b64encode(os.urandom(32)).decode("ascii"))
    assert low == 0.0
    assert low < mid < high


def test_all_rules_against_fake_keys_and_ordinary_code():
    fake_samples = [
        'aws = "AKIA1234567890ABCDEF"',
        'gh = "ghp_' + "aB3" * 12 + '"',
        'gho = "gho_' + "xY9" * 12 + '"',
        'gl = "glpat-AbCdEf1234567890_-Xy"',
        'sl = "xoxb-1234567890-abcdefGHIJKL"',
        'st = "sk_live_0123456789abcdefABCDEF12"',
        'pk = "-----BEGIN OPENSSH PRIVATE KEY-----"',
        'gg = "AIzaSyA1234567890abcdefGHIJKLMNOPQRSTUV"',
        'db_password = "v9#mK2$pL8@qR5!zW1&nX4^bT7*cF0"',
        "db_password = 'v9#mK2$pL8@qR5!zW1&nX4^bT7*cF0'",
        "API_SECRET=v9#mK2$pL8@qR5!zW1&nX4^bT7*cF0",
        "API_TOKEN=v9mK2pL8qR5zW1nX4bT7cF0 # inline comment",
    ]
    for sample in fake_samples:
        res = scan_line(sample, "test.py", 1)
        assert len(res) >= 1, f"Expected finding for: {sample}"
        assert "1234567890ABCDEF" not in res[0].masked

    ordinary_samples = [
        "def calculate_total(items): return sum(items)",
        'token_uuid = "550e8400-e29b-41d4-a716-446655440000"',
        'password_label = "aaaaaaaaaaaaaaaaaaaa"',
        "API_SECRET=aaaaaaaaaaaaaaaaaaaa",
        # Mismatched quote delimiters must NOT match
        'db_password = "v9#mK2$pL8@qR5!zW1&nX4^bT7*cF0\'',
        "db_password = 'v9#mK2$pL8@qR5!zW1&nX4^bT7*cF0\"",
    ]
    for sample in ordinary_samples:
        assert scan_line(sample, "clean.py", 1) == [], f"Unexpected finding for: {sample}"


def test_multi_rule_dedup_and_locations_retention():
    # Matches both GitHub PAT and Generic Secret Assignment on the same line
    gh_tok = "ghp_" + "aB3x9K" * 6
    line = f'github_token = "{gh_tok}"'
    per_line = scan_line(line, "app.py", 10)
    assert len(per_line) == 1
    assert per_line[0].rule == "GitHub Personal Access Token"

    # Even if two findings with same (file, line_no, commit, secret_hash) arrive,
    # deduplicate_and_filter never double-counts them, while retaining distinct locations.
    h = hash_secret(gh_tok)
    dup_same_loc = [
        Finding("GitHub Personal Access Token", "app.py", 10, None, h, "ghp_****"),
        Finding("Generic Secret Assignment", "app.py", 10, None, h, "ghp_****"),
        Finding("GitHub Personal Access Token", "other.py", 42, None, h, "ghp_****"),
    ]
    items = deduplicate_and_filter(dup_same_loc, set())
    assert len(items) == 1
    assert items[0]["count"] == 2
    assert items[0]["locations"] == [
        {"file": "app.py", "line_no": 10, "commit": None},
        {"file": "other.py", "line_no": 42, "commit": None},
    ]


def test_pem_header_context_prevents_global_allowlist_suppression():
    pem_line = "-----BEGIN RSA PRIVATE KEY-----"
    f1 = scan_line(pem_line, "tests/fixture.pem", 1)
    f2 = scan_line(pem_line, "prod/server.pem", 1)
    f3 = scan_line(pem_line, "tests/fixture.pem", 30)
    assert len(f1) == 1 and len(f2) == 1 and len(f3) == 1
    assert len({f1[0].secret_hash, f2[0].secret_hash, f3[0].secret_hash}) == 3

    # Allowlisting the fixture key still reports the production key
    items = deduplicate_and_filter(f1 + f2, {f1[0].secret_hash})
    assert len(items) == 1
    assert items[0]["file"] == "prod/server.pem"


def test_diff_parser_fsm_plus_plus_line_does_not_corrupt_hunk():
    fsm = DiffParserFSM(default_commit="STAGED")
    assert fsm.state is DiffState.EXPECT_HEADER

    diff_lines = [
        "diff --git a/notes.txt b/notes.txt\n",
        "--- a/notes.txt\n",
        "+++ b/notes.txt\n",
        "@@ -1,1 +1,4 @@\n",
        " context_line\n",
        "+++ b/spoofed.txt\n",
        "+AWS_KEY = \"AKIA1234567890ABCDEF\"\n",
        "+--- a/also_not_header.txt\n",
    ]
    fsm.feed_line(diff_lines[0])
    assert fsm.state is DiffState.FILE_META
    fsm.feed_line(diff_lines[1])
    fsm.feed_line(diff_lines[2])
    fsm.feed_line(diff_lines[3])
    assert fsm.state is DiffState.IN_HUNK
    for line in diff_lines[4:]:
        fsm.feed_line(line)
    assert fsm.state is DiffState.FILE_META

    assert len(fsm.findings) == 1
    assert fsm.findings[0].file == "notes.txt"
    assert fsm.findings[0].line_no == 3


def test_working_tree_binary_symlink_and_relative_ignored_dirs(tmp_path: Path):
    # Even if root itself is nested under a directory named '.venv', scanning root must work.
    nested_root = tmp_path / ".venv" / "project"
    nested_root.mkdir(parents=True)

    (nested_root / "app.py").write_text('AWS_KEY = "AKIA1234567890ABCDEF"\n', encoding="utf-8")
    (nested_root / "img.bin").write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00\x00AKIA1234567890ABCDEF")

    # Ignored dirs inside root_path must be skipped
    for ignored in (".git", ".venv", "node_modules"):
        d = nested_root / ignored
        d.mkdir()
        (d / "leak.py").write_text('AWS_KEY = "AKIA1111111111111111"\n', encoding="utf-8")

    outside = tmp_path / "outside.txt"
    outside.write_text('AWS_KEY = "AKIA9999999999999999"\n', encoding="utf-8")
    (nested_root / "escape_link.py").symlink_to(outside)

    findings = scan_working_tree(nested_root)
    assert len(findings) == 1
    assert findings[0].file == "app.py"
    assert findings[0].masked.startswith("AKIA")


def test_git_history_staged_hook_json_allowlist_and_plus_plus_regression(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
):
    _init_repo(tmp_path)

    cfg = tmp_path / "config.py"
    cfg.write_text("line1 = 1\nline2 = 2\nline3 = 3\nline4 = 4\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(tmp_path), "add", "config.py"], check=True)
    subprocess.run(["git", "-C", str(tmp_path), "commit", "-m", "initial"], check=True, stdout=subprocess.DEVNULL)

    # Stage a line starting with '++ ' right before a secret (regression test)
    fake_tok = "ghp_" + "A" * 36
    cfg.write_text(
        f'line1 = 1\nline2 = 2\nline3 = 3\nline4 = 4\n++ comment\nTOKEN = "{fake_tok}"\n',
        encoding="utf-8",
    )
    subprocess.run(["git", "-C", str(tmp_path), "add", "config.py"], check=True)

    # Pre-commit hook mode must block staged secret with exit code 1
    assert cli_main([str(tmp_path), "--hook"]) == 1
    assert "config.py:6" in capsys.readouterr().out

    # --staged --json outputs valid JSON with locations
    assert cli_main([str(tmp_path), "--staged", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert len(payload) == 1
    assert payload[0]["file"] == "config.py"
    assert payload[0]["line_no"] == 6
    assert payload[0]["locations"] == [{"file": "config.py", "line_no": 6, "commit": "STAGED"}]

    # --allowlist suppresses matching hash
    allow_file = tmp_path / "allowlist.txt"
    allow_file.write_text(f"# test allowlist\n{hash_secret(fake_tok)}\n", encoding="utf-8")
    assert cli_main([str(tmp_path), "--hook", "--allowlist", str(allow_file)]) == 0
    capsys.readouterr()

    subprocess.run(["git", "-C", str(tmp_path), "commit", "-m", "add secret"], check=True, stdout=subprocess.DEVNULL)

    # Delete secret in third commit, leaving an UNSTAGED secret in working tree
    cfg.write_text("line1 = 1\nline2 = 2\nline3 = 3\nline4 = 4\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(tmp_path), "add", "config.py"], check=True)
    (tmp_path / "unstaged_secret.env").write_text(
        "AWS_KEY=AKIA1234567890ABCDEF\n", encoding="utf-8"
    )
    # Clean staged changes MUST pass --hook (must NOT fall back to working tree)
    assert cli_main([str(tmp_path), "--hook"]) == 0
    assert "No secrets found." in capsys.readouterr().out
    (tmp_path / "unstaged_secret.env").unlink()

    subprocess.run(["git", "-C", str(tmp_path), "commit", "-m", "remove secret"], check=True, stdout=subprocess.DEVNULL)

    # --history finds secret from commit 2 at line 6
    hist_findings = scan_git_history(tmp_path)
    assert len(hist_findings) == 1
    assert hist_findings[0].commit is not None
    assert hist_findings[0].file == "config.py"
    assert hist_findings[0].line_no == 6

    assert cli_main([str(tmp_path), "--history", "--json"]) == 0
    hist_json = json.loads(capsys.readouterr().out)
    assert len(hist_json) == 1
    assert hist_json[0]["line_no"] == 6


def test_cli_missing_path_and_non_git_errors(tmp_path: Path, capsys: pytest.CaptureFixture[str]):
    missing = tmp_path / "does_not_exist"
    assert cli_main([str(missing)]) == 2
    assert "does not exist" in capsys.readouterr().err

    non_git = tmp_path / "plain_dir"
    non_git.mkdir()
    assert cli_main([str(non_git), "--staged"]) == 2
    assert "not a git repository" in capsys.readouterr().err

    assert cli_main([str(non_git), "--history"]) == 2
    assert "not a git repository" in capsys.readouterr().err

    # Direct calls against a non-git directory surface GitError
    with pytest.raises(GitError):
        scan_git_history(non_git)
    with pytest.raises(GitError):
        scan_staged_changes(non_git)


def test_non_ascii_filename_in_git_diff_with_quotepath_disabled(tmp_path: Path):
    _init_repo(tmp_path)
    secret_file = tmp_path / "café_secrets.txt"
    secret_file.write_text('KEY = "AKIA1234567890ABCDEF"\n', encoding="utf-8")
    subprocess.run(["git", "-C", str(tmp_path), "add", "."], check=True)
    findings = scan_staged_changes(tmp_path)
    assert len(findings) == 1
    assert findings[0].file == "café_secrets.txt"
