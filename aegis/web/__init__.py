"""
aegis.web
=========

Interactive web console and visual analytics platform for AEGIS.
Provides real-time incident exploration, attack graph visualization,
correlation playground, Sigma rule catalog, safe playbook execution,
and operational audit logging.
"""

from __future__ import annotations

from aegis.web.app import create_app

__all__ = ["create_app"]
