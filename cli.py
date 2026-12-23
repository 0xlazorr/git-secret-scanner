"""CLI for Git Secret Scanner."""

import argparse
from pathlib import Path

from report import deduplicate_and_filter, format_report, load_allowlist
from walker import scan_git_history, scan_staged_changes, scan_working_tree


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Git Secret Scanner")
    parser.add_argument("path", nargs="?", default=".", help="Repository path")
    parser.add_argument("--history", action="store_true", help="Also scan git history")
    parser.add_argument("--staged", action="store_true", help="Scan only git staged index changes")
    parser.add_argument("--json", action="store_true", help="Output JSON")
    parser.add_argument("--allowlist", default=None, help="Path to allowlist.txt")
    parser.add_argument("--hook", action="store_true", help="Pre-commit hook mode: exit 1 if secrets found")
    args = parser.parse_args(argv)

    repo_path = Path(args.path)
    is_git_repo = (repo_path / ".git").exists()

    if args.staged:
        findings = scan_staged_changes(repo_path)
    elif args.hook and is_git_repo:
        staged = scan_staged_changes(repo_path)
        findings = staged if staged else scan_working_tree(repo_path)
    else:
        findings = scan_working_tree(repo_path)

    if args.history and is_git_repo:
        findings.extend(scan_git_history(repo_path))

    allowlist = load_allowlist(args.allowlist)
    items = deduplicate_and_filter(findings, allowlist)
    print(format_report(items, as_json=args.json))

    if args.hook and items:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
