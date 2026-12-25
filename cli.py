"""CLI for Git Secret Scanner."""

import argparse
from pathlib import Path
import sys

from report import deduplicate_and_filter, format_report, load_allowlist
from walker import (
    GitError,
    is_git_repo,
    scan_git_history,
    scan_staged_changes,
    scan_working_tree,
)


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
    if not repo_path.exists():
        print(f"Error: Path does not exist: {repo_path}", file=sys.stderr)
        return 2

    in_git_repo = is_git_repo(repo_path)

    try:
        allowlist = load_allowlist(args.allowlist)

        if args.staged:
            if not in_git_repo:
                print(f"Error: '{repo_path}' is not a git repository.", file=sys.stderr)
                return 2
            findings = scan_staged_changes(repo_path)
        elif args.hook and in_git_repo:
            # Never fall back to scanning the entire working tree when staged diff is clean.
            findings = scan_staged_changes(repo_path)
        else:
            findings = scan_working_tree(repo_path)

        if args.history:
            if not in_git_repo:
                print(f"Error: '{repo_path}' is not a git repository.", file=sys.stderr)
                return 2
            findings.extend(scan_git_history(repo_path))
    except (GitError, FileNotFoundError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    items = deduplicate_and_filter(findings, allowlist)
    print(format_report(items, as_json=args.json))

    if args.hook and items:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
