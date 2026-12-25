"""Deduplication, allowlist filtering, and reporting."""

import json
from dataclasses import asdict
from pathlib import Path

from walker import Finding


def load_allowlist(path: str | Path | None) -> set[str]:
    if not path:
        return set()
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"Allowlist file not found: {p}")
    return {
        line.strip()
        for line in p.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    }


def deduplicate_and_filter(findings: list[Finding], allowlist: set[str]) -> list[dict]:
    seen_occurrences: set[tuple[str, int, str | None, str]] = set()
    grouped: dict[str, dict] = {}
    for f in findings:
        if f.secret_hash in allowlist:
            continue
        occurrence_key = (f.file, f.line_no, f.commit, f.secret_hash)
        if occurrence_key in seen_occurrences:
            continue
        seen_occurrences.add(occurrence_key)

        location = {"file": f.file, "line_no": f.line_no, "commit": f.commit}
        if f.secret_hash not in grouped:
            entry = asdict(f)
            entry["count"] = 1
            entry["locations"] = [location]
            grouped[f.secret_hash] = entry
        else:
            grouped[f.secret_hash]["count"] += 1
            grouped[f.secret_hash]["locations"].append(location)
    return list(grouped.values())


def format_report(items: list[dict], as_json: bool = False) -> str:
    if as_json:
        return json.dumps(items, indent=2)
    if not items:
        return "No secrets found."
    lines = []
    for item in items:
        loc = f"{item['file']}:{item['line_no']}"
        if item.get("commit"):
            loc = f"{item['commit'][:8]} {loc}"
        lines.append(
            f"[{item['rule']}] {loc} | {item['masked']} (count={item['count']}, hash={item['secret_hash'][:12]})"
        )
    return "\n".join(lines)
