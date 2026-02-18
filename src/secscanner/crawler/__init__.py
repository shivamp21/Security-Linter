"""Repository crawler: discover Python files, packages, entry points, sensitive components."""

from secscanner.crawler.repo import crawl_repository, get_entry_points
from secscanner.crawler.inventory import inventory_sensitive_components
from secscanner.crawler.frameworks import detect_frameworks, get_route_auth_info

__all__ = [
    "crawl_repository",
    "get_entry_points",
    "inventory_sensitive_components",
    "detect_frameworks",
    "get_route_auth_info",
]
