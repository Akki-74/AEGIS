"""
aegis.eval — Detection evaluation, coverage matrix, noise metrics, and TTT.

Exported classes:
- :class:`CoverageAnalyzer`
- :class:`NoiseAnalyzer`
- :class:`FPAnalyzer`
- :class:`TTTAnalyzer`
- :class:`ResilienceTester`
"""

from importlib import import_module
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from aegis.eval.coverage import CoverageAnalyzer
    from aegis.eval.false_positives import FPAnalyzer
    from aegis.eval.noise import NoiseAnalyzer
    from aegis.eval.ttt import ResilienceTester, TTTAnalyzer

__all__ = [
    "CoverageAnalyzer",
    "NoiseAnalyzer",
    "FPAnalyzer",
    "TTTAnalyzer",
    "ResilienceTester",
]


def __getattr__(name: str) -> Any:
    """Load tabular analyzers only when requested, including on browser runtimes."""
    modules = {
        "CoverageAnalyzer": "coverage",
        "NoiseAnalyzer": "noise",
        "FPAnalyzer": "false_positives",
        "TTTAnalyzer": "ttt",
        "ResilienceTester": "ttt",
    }
    if name not in modules:
        raise AttributeError(name)
    value = getattr(import_module(f"aegis.eval.{modules[name]}"), name)
    globals()[name] = value
    return value
