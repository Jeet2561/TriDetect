"""Vercel entrypoint for the ML malware and intrusion detection API.

Vercel's Python runtime looks for a module-level Flask instance named ``app``
at a supported entrypoint (the repository root, ``src/`` or ``app/``). The real
application lives in :mod:`backend.app`; this module simply re-exports it so the
same code powers both the local dashboard and the serverless deployment.
"""

from backend.app import app

__all__ = ["app"]
