"""Regex rules for detecting known secret formats."""

import re

UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$")

RULES: list[tuple[str, re.Pattern[str]]] = [
    ("AWS Access Key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GitHub Personal Access Token", re.compile(r"\bghp_[A-Za-z0-9]{36}\b")),
    ("GitHub OAuth Token", re.compile(r"\bgho_[A-Za-z0-9]{36}\b")),
    ("GitLab PAT", re.compile(r"\bglpat-[A-Za-z0-9\-_]{20}\b")),
    ("Slack Bot/User Token", re.compile(r"\bxox[baprs]-[0-9A-Za-z\-]{10,48}\b")),
    ("Stripe Live Secret Key", re.compile(r"\bsk_live_[0-9a-zA-Z]{24,99}\b")),
    ("Private Key Header", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----")),
    ("Google API Key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
    (
        "Generic Secret Assignment",
        re.compile(
            r"(?i)\b[A-Za-z0-9_]*(?:api_key|apikey|secret|token|password|passwd)[A-Za-z0-9_]*"
            r"(?:\s*:\s*[A-Za-z0-9_\[\]| ]+)?\s*[:=]\s*"
            r"(?:"
            r"(?P<quote>['\"])(?P<quoted>[^\s'\"]{16,})(?P=quote)"
            r"|"
            r"(?P<unquoted>[^\s'\"(),;\[\]{}]{16,})(?=[,;]?(\s|$))"
            r")"
        ),
    ),
]
