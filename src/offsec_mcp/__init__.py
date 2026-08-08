"""offsec-mcp — offensive-security tooling exposed over the Model Context Protocol."""

__version__ = "0.1.0"

from .server import main, mcp

__all__ = ["__version__", "main", "mcp"]
