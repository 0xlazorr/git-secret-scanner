# git-secret-scanner

Working-tree, staged-index, and git-history secret scanner.

## Architecture

Combines format-specific regular expressions with Shannon entropy thresholds to detect leaked credentials across working trees, staged pre-commit diffs, and full git commit history while masking output and deduplicating findings by SHA-256 hash.

## Usage & Verification

```bash
python cli.py /path/to/repo --history
python cli.py /path/to/repo --hook
pytest -q tests/test_scanner.py
```
