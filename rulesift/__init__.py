"""rulesift: find shadowed, redundant and risky rules in firewall exports."""
from .analyze import analyze
from .readers import load

__version__ = "0.1.0"
__all__ = ["analyze", "load", "__version__"]
