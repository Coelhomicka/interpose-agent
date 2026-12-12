"""The installed package version, read once from its metadata (pyproject.toml is the source)."""

from __future__ import annotations

import importlib.metadata

try:
    __version__ = importlib.metadata.version("interpose")
except importlib.metadata.PackageNotFoundError:  # running from a source tree that was never installed
    __version__ = "dev"
