"""
Attacker-scoped filesystem persistence.

A vanilla honeypot rebuilds its fake filesystem per TCP session, so any file an
attacker drops or edit they make vanishes the moment they reconnect -- a tell,
and a missed intelligence opportunity. This store keys a filesystem snapshot to
the *attacker* (source IP by default) rather than the connection, so a returning
operator finds their ``/tmp/x.sh``, their ``.bash_history``, and their created
directories exactly where they left them.

Snapshots are the small mutation deltas produced by ``RealisticFilesystem.
export_state`` (not the full base image) and are stored one JSON file per
attacker key under a directory. Off unless ``persistence.enabled`` is set.
"""

from __future__ import annotations

import hashlib
import json
import os
from typing import Any, Dict, Optional


class AttackerFSStore:
    def __init__(self, config: Dict[str, Any], logger):
        self.logger = logger
        cfg = config or {}
        self.enabled: bool = bool(cfg.get("enabled", False))
        self.directory: str = cfg.get("directory", "data/fs_state")
        # Bound how much a single attacker can make us persist.
        self.max_bytes: int = int(cfg.get("max_state_bytes", 2 * 1024 * 1024))
        if self.enabled:
            try:
                os.makedirs(self.directory, exist_ok=True)
            except Exception as exc:  # pragma: no cover - defensive
                self.logger.warning("Could not create fs_state dir: %s", exc)
                self.enabled = False

    def _path_for(self, key: str) -> str:
        digest = hashlib.sha256(key.encode("utf-8", "replace")).hexdigest()[:24]
        return os.path.join(self.directory, f"{digest}.json")

    def load(self, key: str) -> Optional[Dict[str, Any]]:
        if not self.enabled or not key:
            return None
        path = self._path_for(key)
        if not os.path.exists(path):
            return None
        try:
            with open(path, "r") as fh:
                return json.load(fh)
        except Exception as exc:
            self.logger.debug("Could not load fs state for %s: %s", key, exc)
            return None

    def save(self, key: str, state: Dict[str, Any]) -> None:
        if not self.enabled or not key or not state:
            return
        # Skip writing an empty (no-mutation) snapshot.
        if not any(
            state.get(k) for k in ("written", "created_dirs", "removed", "history")
        ):
            return
        try:
            blob = json.dumps(state)
        except Exception as exc:  # pragma: no cover - defensive
            self.logger.debug("Could not serialize fs state: %s", exc)
            return
        if len(blob) > self.max_bytes:
            self.logger.warning(
                "fs state for %s exceeds %d bytes; not persisting", key, self.max_bytes
            )
            return
        try:
            with open(self._path_for(key), "w") as fh:
                fh.write(blob)
        except Exception as exc:
            self.logger.debug("Could not save fs state for %s: %s", key, exc)

    def apply_to(self, key: str, filesystem) -> bool:
        """Restore a saved snapshot onto ``filesystem``. Returns True if applied."""
        state = self.load(key)
        if not state:
            return False
        try:
            filesystem.import_state(state)
            return True
        except Exception as exc:  # pragma: no cover - defensive
            self.logger.debug("Could not apply fs state for %s: %s", key, exc)
            return False
