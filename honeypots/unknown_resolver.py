"""
Unknown-command resolver.

Ties together the two high-interaction fallbacks so the SSH shell has a single
thing to ask when it hits a command it does not emulate. Order of preference:

  1. Sandbox shell (real execution in a jailed container) -- highest fidelity.
  2. LLM synthesizer -- plausible output when no sandbox is available.
  3. ``None`` -- caller keeps the built-in ``command not found``.

Both backends are optional and independently config-gated; with neither enabled
this resolver is a cheap no-op that always returns ``None``.
"""

from __future__ import annotations

from typing import Any, Dict, Optional


class UnknownCommandResolver:
    def __init__(self, config: Dict[str, Any], logger, system_profile=None):
        self.logger = logger
        self.sandbox = None
        self.synthesizer = None

        sandbox_cfg = (config or {}).get("sandbox_shell", {})
        synth_cfg = (config or {}).get("command_synthesis", {})

        if sandbox_cfg.get("enabled"):
            try:
                from honeypots.sandbox_shell import SandboxShell

                self.sandbox = SandboxShell(sandbox_cfg, logger)
            except Exception as exc:  # pragma: no cover - defensive
                logger.warning("Could not init sandbox shell: %s", exc)

        if synth_cfg.get("enabled"):
            try:
                from honeypots.command_synthesizer import CommandSynthesizer

                self.synthesizer = CommandSynthesizer(synth_cfg, logger, system_profile)
            except Exception as exc:  # pragma: no cover - defensive
                logger.warning("Could not init command synthesizer: %s", exc)

    @property
    def active(self) -> bool:
        return bool(self.sandbox or self.synthesizer)

    async def resolve(
        self, command: str, cwd: str, username: str, session_key: str
    ) -> Optional[str]:
        """Return replacement output for an unknown command, or ``None``."""
        if self.sandbox is not None:
            try:
                out = await self.sandbox.run(command, session_key=session_key, cwd=cwd)
                if out is not None:
                    return out
            except Exception as exc:
                self.logger.debug("sandbox resolve failed: %s", exc)

        if self.synthesizer is not None:
            try:
                out = await self.synthesizer.synthesize(
                    command, cwd=cwd, username=username
                )
                if out is not None:
                    return out
            except Exception as exc:
                self.logger.debug("synthesizer resolve failed: %s", exc)

        return None

    async def close_session(self, session_key: str) -> None:
        if self.sandbox is not None:
            await self.sandbox.close_session(session_key)

    async def shutdown(self) -> None:
        if self.sandbox is not None:
            await self.sandbox.shutdown()
