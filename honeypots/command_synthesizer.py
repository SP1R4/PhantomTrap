"""
LLM command synthesizer.

When the emulated SSH shell meets a command it has no hand-written handler for,
this module can ask an LLM to produce plausible stdout that is consistent with
the honeypot's advertised system identity (kernel, hostname, distro, users). The
goal is to remove the single most reliable emulator tell -- ``command not
found`` for anything outside the built-in set.

Design constraints:
  * Off by default. Enabled only via config (``command_synthesis.enabled``).
  * Deterministic where it matters: responses are cached on disk keyed by
    (command, cwd, identity) so a returning attacker sees the same output and
    the honeypot never contradicts itself.
  * Fail-open to the caller as ``None`` -- if the SDK is missing, no API key is
    set, the call errors, or the model returns something unusable, the shell
    falls back to its normal ``command not found`` behaviour.
  * Never executes anything. The model only produces text.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from typing import Any, Dict, Optional


# Output that clearly indicates the model "broke character" -- we reject these
# rather than leak that a language model is behind the shell.
_LEAK_MARKERS = (
    "as an ai",
    "language model",
    "i cannot",
    "i can't help",
    "i'm sorry",
    "cannot assist",
    "```",
)


class CommandSynthesizer:
    """Synthesizes plausible shell output for unknown commands via an LLM."""

    def __init__(self, config: Dict[str, Any], logger, system_profile=None):
        self.logger = logger
        self.profile = system_profile
        cfg = config or {}
        self.enabled: bool = bool(cfg.get("enabled", False))
        self.model: str = cfg.get("model", "claude-haiku-4-5-20251001")
        self.max_tokens: int = int(cfg.get("max_tokens", 512))
        self.timeout: float = float(cfg.get("timeout", 12))
        self.api_key_env: str = cfg.get("api_key_env", "ANTHROPIC_API_KEY")
        self.cache_path: str = cfg.get("cache_path", "data/command_cache.json")
        # A ceiling so a chatty attacker cannot run up an unbounded bill.
        self.max_calls: int = int(cfg.get("max_calls_per_run", 500))

        self._calls_made = 0
        self._cache: Dict[str, str] = {}
        self._client = None
        self._load_cache()

        if self.enabled:
            self._init_client()

    # -- setup -------------------------------------------------------------

    def _init_client(self) -> None:
        api_key = os.environ.get(self.api_key_env)
        if not api_key:
            self.logger.warning(
                "command_synthesis enabled but %s is not set; disabling",
                self.api_key_env,
            )
            self.enabled = False
            return
        try:
            import anthropic  # noqa: F401
        except ImportError:
            self.logger.warning(
                "command_synthesis enabled but the 'anthropic' package is not "
                "installed; disabling"
            )
            self.enabled = False
            return
        try:
            self._client = anthropic.AsyncAnthropic(api_key=api_key)
        except Exception as exc:  # pragma: no cover - defensive
            self.logger.warning("Failed to init Anthropic client: %s", exc)
            self.enabled = False

    def _load_cache(self) -> None:
        try:
            if os.path.exists(self.cache_path):
                with open(self.cache_path, "r") as fh:
                    self._cache = json.load(fh)
        except Exception as exc:  # pragma: no cover - defensive
            self.logger.warning("Could not load command cache: %s", exc)
            self._cache = {}

    def _persist_cache(self) -> None:
        try:
            os.makedirs(os.path.dirname(self.cache_path) or ".", exist_ok=True)
            with open(self.cache_path, "w") as fh:
                json.dump(self._cache, fh)
        except Exception as exc:  # pragma: no cover - defensive
            self.logger.debug("Could not persist command cache: %s", exc)

    # -- prompt ------------------------------------------------------------

    def _identity_block(self) -> str:
        p = self.profile
        if not p:
            return (
                "Hostname: server\nKernel: 5.15.0-56-generic\n"
                "Distro: Ubuntu 22.04.3 LTS\nArch: x86_64"
            )
        return (
            f"Hostname: {p.hostname}\n"
            f"Kernel: {p.kernel_version}\n"
            f"Distro: {p.distro_name} {p.distro_version}\n"
            f"Arch: x86_64\n"
            f"CPU: {p.cpu_model} ({p.cpu_cores} cores)\n"
            f"Memory: {p.memory_mb} MB"
        )

    def _build_prompt(self, command: str, cwd: str, username: str) -> str:
        return (
            "You are the stdout of a Linux shell on a real server. A user just "
            "ran a command. Output ONLY the exact bytes that command would print "
            "to the terminal -- no explanation, no markdown, no commentary, no "
            "code fences. If the command would produce no output, return an empty "
            "response. If the command does not exist, return exactly:\n"
            f"bash: <name>: command not found\n\n"
            "The server you are emulating:\n"
            f"{self._identity_block()}\n\n"
            f"Current user: {username}\n"
            f"Working directory: {cwd}\n\n"
            f"Command: {command}\n\n"
            "Terminal output:"
        )

    # -- caching -----------------------------------------------------------

    def _cache_key(self, command: str, cwd: str, username: str) -> str:
        ident = self.profile.hostname if self.profile else "server"
        raw = f"{ident}\x00{username}\x00{cwd}\x00{command.strip()}"
        return hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()

    # -- public API --------------------------------------------------------

    async def synthesize(
        self, command: str, cwd: str = "/root", username: str = "root"
    ) -> Optional[str]:
        """Return synthesized stdout for ``command`` or ``None`` to fall back.

        Safe to call unconditionally; returns ``None`` when disabled.
        """
        if not command.strip():
            return None

        key = self._cache_key(command, cwd, username)
        if key in self._cache:
            return self._cache[key]

        if not self.enabled or self._client is None:
            return None
        if self._calls_made >= self.max_calls:
            self.logger.warning("command_synthesis call ceiling reached; falling back")
            return None

        self._calls_made += 1
        try:
            resp = await self._client.messages.create(
                model=self.model,
                max_tokens=self.max_tokens,
                messages=[
                    {
                        "role": "user",
                        "content": self._build_prompt(command, cwd, username),
                    }
                ],
                timeout=self.timeout,
            )
        except Exception as exc:
            self.logger.debug("command_synthesis call failed: %s", exc)
            return None

        text = self._extract_text(resp)
        text = self._sanitize(text)
        if text is None:
            return None

        self._cache[key] = text
        self._persist_cache()
        return text

    @staticmethod
    def _extract_text(resp: Any) -> str:
        try:
            parts = []
            for block in resp.content:
                if getattr(block, "type", None) == "text":
                    parts.append(block.text)
            return "".join(parts)
        except Exception:  # pragma: no cover - defensive
            return ""

    def _sanitize(self, text: str) -> Optional[str]:
        """Reject model output that would blow the cover; else normalize it."""
        if text is None:
            return None
        stripped = text.strip("\n")
        low = stripped.lower()
        for marker in _LEAK_MARKERS:
            if marker in low:
                return None
        # Strip a stray leading/trailing code fence if the model added one.
        stripped = re.sub(r"^```[a-zA-Z]*\n?|\n?```$", "", stripped)
        return stripped
