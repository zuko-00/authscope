"""AuthScope — async multi-role IDOR/BOLA & access control differential tester."""

from .models import Endpoint, Finding, Profile, Severity
from .scanner import Scanner

__all__ = ["Endpoint", "Finding", "Profile", "Severity", "Scanner"]
__version__ = "2.0.0"
