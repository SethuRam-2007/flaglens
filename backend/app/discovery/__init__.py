"""Feature-flag discovery (Module 1)."""

from app.discovery.scanner import FlagUsage, discover_flags, format_report

__all__ = ["FlagUsage", "discover_flags", "format_report"]
