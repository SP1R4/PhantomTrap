"""
Sandboxed real-shell fallback (high-interaction mode).

For commands the emulator does not implement, this module can proxy execution
into a disposable, network-isolated Linux container and return the *real*
output. That gives perfect fidelity for arbitrary tooling (an attacker's own
uploaded binary, an obscure coreutil, unusual flags) while the fast emulated
path still handles the common 90%.

Containment is the whole game here, so the defaults are deliberately strict:
  * ``--network none``          -- no egress from the executed command, ever.
  * ``--read-only`` rootfs      -- with a small tmpfs for scratch.
  * dropped capabilities        -- ``--cap-drop ALL``, ``--security-opt no-new-privileges``.
  * cpu / memory / pid caps     -- bound blast radius.
  * wall-clock timeout          -- a hung or looping command cannot wedge a slot.

A single container is kept alive per attacker session so that state built up
across commands (``cd``, created files) persists within that session, matching
what a real box would do. Everything is off unless ``sandbox_shell.enabled`` is
set, and if Docker is not present the module disables itself and the shell falls
back to the emulator.
"""

from __future__ import annotations

import asyncio
import shlex
from typing import Any, Dict, List, Optional


class SandboxShell:
    """Runs unknown commands inside a jailed, egress-blocked container."""

    def __init__(self, config: Dict[str, Any], logger):
        self.logger = logger
        cfg = config or {}
        self.enabled: bool = bool(cfg.get("enabled", False))
        self.backend: str = cfg.get("backend", "docker")
        self.image: str = cfg.get("image", "ubuntu:22.04")
        # 'none' is the safe default and cannot be silently widened without a
        # deliberate config change.
        self.network: str = cfg.get("network", "none")
        self.timeout: float = float(cfg.get("timeout", 8))
        self.memory: str = cfg.get("memory", "256m")
        self.cpus: str = str(cfg.get("cpus", "0.5"))
        self.pids_limit: int = int(cfg.get("pids_limit", 128))
        self.workdir: str = cfg.get("workdir", "/root")
        self.max_output_bytes: int = int(cfg.get("max_output_bytes", 64 * 1024))
        self.read_only: bool = bool(cfg.get("read_only", True))

        # session_key -> container name
        self._containers: Dict[str, str] = {}
        self._docker: Optional[str] = None

        if self.enabled:
            asyncio.ensure_future(self._probe_backend())

    # -- backend discovery -------------------------------------------------

    async def _probe_backend(self) -> None:
        if self.backend != "docker":
            self.logger.warning(
                "sandbox_shell backend '%s' not supported; disabling", self.backend
            )
            self.enabled = False
            return
        try:
            proc = await asyncio.create_subprocess_exec(
                "docker",
                "version",
                "--format",
                "{{.Server.Version}}",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            await asyncio.wait_for(proc.communicate(), timeout=8)
            if proc.returncode == 0:
                self._docker = "docker"
                self.logger.info("sandbox_shell: docker backend ready")
            else:
                self.logger.warning("sandbox_shell: docker not usable; disabling")
                self.enabled = False
        except Exception as exc:
            self.logger.warning(
                "sandbox_shell: docker probe failed (%s); disabling", exc
            )
            self.enabled = False

    def _run_args(self, session_key: str) -> List[str]:
        """docker run args for the persistent per-session container."""
        name = f"phantomtrap_sbx_{abs(hash(session_key)) & 0xFFFFFFFF:x}"
        args = [
            "docker",
            "run",
            "-d",
            "--rm",
            "--name",
            name,
            "--network",
            self.network,
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges",
            "--pids-limit",
            str(self.pids_limit),
            "--memory",
            self.memory,
            "--cpus",
            self.cpus,
            "--workdir",
            self.workdir,
        ]
        if self.read_only:
            args += ["--read-only", "--tmpfs", "/tmp:rw,size=32m", "--tmpfs", "/run"]
        # Keep it alive so we can exec into it across commands.
        args += [self.image, "sleep", str(int(self.timeout * 200))]
        return args, name

    # -- lifecycle ---------------------------------------------------------

    async def _ensure_container(self, session_key: str) -> Optional[str]:
        if session_key in self._containers:
            return self._containers[session_key]
        args, name = self._run_args(session_key)
        try:
            proc = await asyncio.create_subprocess_exec(
                *args,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            _, err = await asyncio.wait_for(proc.communicate(), timeout=30)
            if proc.returncode != 0:
                self.logger.warning(
                    "sandbox_shell: failed to start container: %s",
                    err.decode("utf-8", "replace").strip(),
                )
                return None
        except Exception as exc:
            self.logger.warning("sandbox_shell: container start error: %s", exc)
            return None
        self._containers[session_key] = name
        return name

    async def run(
        self, command: str, session_key: str = "default", cwd: Optional[str] = None
    ) -> Optional[str]:
        """Execute ``command`` in the session's jail; return combined output.

        Returns ``None`` (caller falls back to the emulator) when disabled, the
        backend is unavailable, or execution could not be attempted.
        """
        if not self.enabled or self._docker is None:
            return None
        if not command.strip():
            return None

        name = await self._ensure_container(session_key)
        if not name:
            return None

        workdir = cwd or self.workdir
        # Run the attacker's line through bash inside the jail. The container has
        # no network and dropped caps, so this is contained; we still never run
        # it on the host.
        exec_args = [
            "docker",
            "exec",
            "-w",
            workdir,
            name,
            "/bin/bash",
            "-lc",
            command,
        ]
        try:
            proc = await asyncio.create_subprocess_exec(
                *exec_args,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
            )
            out, _ = await asyncio.wait_for(proc.communicate(), timeout=self.timeout)
        except asyncio.TimeoutError:
            self.logger.debug("sandbox_shell: command timed out: %s", command)
            return ""
        except Exception as exc:
            self.logger.debug("sandbox_shell: exec error: %s", exc)
            return None

        text = out.decode("utf-8", "replace")
        if len(text) > self.max_output_bytes:
            text = text[: self.max_output_bytes]
        return text.rstrip("\n")

    async def close_session(self, session_key: str) -> None:
        """Tear down a session's container."""
        name = self._containers.pop(session_key, None)
        if not name:
            return
        try:
            proc = await asyncio.create_subprocess_exec(
                "docker",
                "rm",
                "-f",
                name,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL,
            )
            await asyncio.wait_for(proc.communicate(), timeout=15)
        except Exception:  # pragma: no cover - best effort cleanup
            pass

    async def shutdown(self) -> None:
        for key in list(self._containers):
            await self.close_session(key)

    @staticmethod
    def _quote(command: str) -> str:  # kept for callers that pre-tokenize
        return shlex.quote(command)
