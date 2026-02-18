"""Taint tracking: sources, sinks, and data-flow propagation."""

from secscanner.taint.sources import SOURCE_PATTERNS, is_source_call
from secscanner.taint.sinks import SINK_PATTERNS, is_sink_call
from secscanner.taint.tracker import TaintTracker, track_taint

__all__ = [
    "SOURCE_PATTERNS",
    "is_source_call",
    "SINK_PATTERNS",
    "is_sink_call",
    "TaintTracker",
    "track_taint",
]
