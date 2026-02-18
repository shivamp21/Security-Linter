"""Secret detection: regex, entropy, allowlist."""

from secscanner.secrets.detector import SecretDetector, scan_file_for_secrets
from secscanner.secrets.patterns import PATTERNS, SAFE_PATTERNS

__all__ = ["SecretDetector", "scan_file_for_secrets", "PATTERNS", "SAFE_PATTERNS"]
