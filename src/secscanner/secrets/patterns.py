"""Secret patterns and safe allowlist (test keys, placeholders)."""

import re
from typing import Sequence

# (pattern, description); order matters for first match
PATTERNS: list[tuple[re.Pattern, str]] = [
    (re.compile(r"(?i)(api[_-]?key|apikey)\s*[=:]\s*['\"]?([a-zA-Z0-9_\-]{20,})['\"]?"), "API key"),
    (re.compile(r"(?i)(secret|password|passwd|pwd)\s*[=:]\s*['\"]([^'\"]{8,})['\"]"), "Secret/password"),
    (re.compile(r"sk_live_[a-zA-Z0-9]{24,}"), "Stripe secret key"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "AWS access key ID"),
    (re.compile(r"(?i)bearer\s+[a-zA-Z0-9_\-\.]{20,}"), "Bearer token"),
]

# Substrings that indicate a safe/test value (variable name or value)
SAFE_PATTERNS: Sequence[str] = (
    "test", "example", "sample", "dummy", "placeholder", "xxx", "your_", "fake", "mock",
    "CHANGE_ME", "REPLACE_ME", "TODO", "<", ">",
)
