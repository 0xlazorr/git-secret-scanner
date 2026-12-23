"""Tests for Git Secret Scanner."""

import base64
import os
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from cli import main as cli_main
from entropy import shannon_entropy
from report import deduplicate_and_filter
from walker import hash_secret, scan_git_history, scan_line, scan_working_tree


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
    ]
    for sample in fake_samples:
        res = scan_line(sample, "test.py", 1)
        assert len(res) >= 1, f"Expected finding for: {sample}"
        # Ensure full secret is never present in masked output
        assert "1234567890ABCDEF" not in res[0].masked

    ordinary_samples = [
        "def calculate_total(items): return sum(items)",
        'token_uuid = "550e8400-e29b-41d4-a716-446655440000"',
        'password_label = "aaaaaaaaaaaaaaaaaaaa"',
    ]
    for sample in ordinary_samples:
        assert scan_line(sample, "clean.py", 1) == []


def test_working_tree_binary_and_symlink_skip(tmp_path: Path):
    (tmp_path / "app.py").write_text('AWS_KEY = "AKIA1234567890ABCDEF"\n', encoding="utf-8")
    (tmp_path / "img.bin").write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00\x00AKIA1234567890ABCDEF")

    outside = tmp_path.parent / f"outside_{tmp_path.name}.txt"
    outside.write_text('AWS_KEY = "AKIA9999999999999999"\n', encoding="utf-8")
    try:
        (tmp_path / "escape_link.py").symlink_to(outside)
        findings = scan_working_tree(tmp_path)
        assert len(findings) == 1
        assert findings[0].file == "app.py"
        assert findings[0].masked.startswith("AKIA")
    finally:
        outside.unlink(missing_ok=True)


def test_git_history_context_line_numbers_dedup_allowlist_and_hook(tmp_path: Path):
    subprocess.run(["git", "init", str(tmp_path)], check=True, stdout=subprocess.DEVNULL)
    subprocess.run(["git", "-C", str(tmp_path), "config", "user.email", "t@example.com"], check=True)
    subprocess.run(["git", "-C", str(tmp_path), "config", "user.name", "Test"], check=True)

    cfg = tmp_path / "config.py"
    cfg.write_text("line1 = 1\nline2 = 2\nline3 = 3\nline4 = 4\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(tmp_path), "add", "config.py"], check=True)
    subprocess.run(["git", "-C", str(tmp_path), "commit", "-m", "initial"], check=True, stdout=subprocess.DEVNULL)

    # Add secret on line 5 (after 3 context lines in unified diff)
    fake_tok = "ghp_" + "A" * 36
    cfg.write_text(f'line1 = 1\nline2 = 2\nline3 = 3\nline4 = 4\nTOKEN = "{fake_tok}"\n', encoding="utf-8")
    subprocess.run(["git", "-C", str(tmp_path), "add", "config.py"], check=True)

    # Pre-commit hook mode must block staged secret with exit code 1
    assert cli_main([str(tmp_path), "--hook"]) == 1

    subprocess.run(["git", "-C", str(tmp_path), "commit", "-m", "add secret"], check=True, stdout=subprocess.DEVNULL)

    # Delete secret in third commit
    cfg.write_text("line1 = 1\nline2 = 2\nline3 = 3\nline4 = 4\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(tmp_path), "add", "config.py"], check=True)
    assert cli_main([str(tmp_path), "--hook"]) == 0
    subprocess.run(["git", "-C", str(tmp_path), "commit", "-m", "remove secret"], check=True, stdout=subprocess.DEVNULL)

    hist_findings = scan_git_history(tmp_path)
    assert len(hist_findings) == 1
    assert hist_findings[0].commit is not None
    assert hist_findings[0].line_no == 5

    items = deduplicate_and_filter(hist_findings, set())
    assert len(items) == 1
    assert items[0]["count"] == 1

    items_filtered = deduplicate_and_filter(hist_findings, {hash_secret(fake_tok)})
    assert items_filtered == []
