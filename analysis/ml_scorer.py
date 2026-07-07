"""
ML-based threat scoring.

The rule-based scorer in ``threat_analyzer`` counts pattern hits, so a novel
campaign that dodges the hand-written regexes scores near zero. This module adds
a feature-based model on top of the same session data.

It degrades gracefully in three tiers:

  1. A trained scikit-learn model on disk (``model_path``) -- used if present
     and scikit-learn is importable.
  2. Otherwise a built-in, dependency-free logistic model with hand-tuned
     weights over the extracted features. Always available.
  3. The caller (ThreatAnalyzer) keeps its own rule score as a floor, so the ML
     score can raise a verdict but the regex signal is never lost.

``extract_features`` is deliberately public and pure so it can feed both
inference and offline training.
"""

from __future__ import annotations

import json
import math
import os
from typing import Any, Dict, List


# Feature order is fixed -- training and inference must agree on it.
FEATURE_NAMES: List[str] = [
    "command_count",
    "unique_ratio",
    "malware_count",
    "successful_auth",
    "download_cmds",
    "reverse_shell_signal",
    "privesc_signal",
    "encoded_payload_signal",
    "persistence_signal",
    "recon_signal",
    "distinct_indicators",
    "avg_cmd_len",
]

# Hand-tuned weights for the built-in logistic fallback. Chosen so the score
# tracks the intuitive severity ordering; retrained weights from a real corpus
# can replace these via a saved sklearn model.
_FALLBACK_WEIGHTS: Dict[str, float] = {
    "command_count": 0.06,
    "unique_ratio": 0.4,
    "malware_count": 1.6,
    "successful_auth": 0.8,
    "download_cmds": 0.7,
    "reverse_shell_signal": 1.5,
    "privesc_signal": 1.0,
    "encoded_payload_signal": 1.1,
    "persistence_signal": 1.0,
    "recon_signal": 0.5,
    "distinct_indicators": 0.5,
    "avg_cmd_len": 0.01,
}
_FALLBACK_BIAS = -2.2


_DOWNLOAD_TOKENS = ("wget", "curl", "tftp", "fetch")
_REVERSE_SHELL_TOKENS = (
    "/dev/tcp/",
    "nc -e",
    "ncat -e",
    "bash -i",
    "socat",
    "pty.spawn",
)
_PRIVESC_TOKENS = ("sudo -l", "-perm -4000", "-perm 4000", "getcap", "pkexec")
_ENCODED_TOKENS = ("base64 -d", "base64 --decode", "-enc ", "eval(", "|base64")
_PERSIST_TOKENS = (
    "crontab",
    "authorized_keys",
    "systemctl enable",
    "/etc/cron",
    "rc.local",
)
_RECON_TOKENS = (
    "uname",
    "whoami",
    "id",
    "ps aux",
    "netstat",
    "ifconfig",
    "/etc/passwd",
)


def _count_signal(commands: List[str], tokens) -> int:
    hits = 0
    for cmd in commands:
        low = cmd.lower()
        if any(tok in low for tok in tokens):
            hits += 1
    return hits


class MLThreatScorer:
    """Scores a session 0-10 using a learned or built-in model."""

    def __init__(self, config: Dict[str, Any] = None, logger=None):
        cfg = config or {}
        self.logger = logger
        self.enabled: bool = bool(cfg.get("enabled", True))
        self.model_path: str = cfg.get("model_path", "data/models/threat_model.pkl")
        self._sk_model = None
        self._load_model()

    def _log(self, level: str, msg: str, *args) -> None:
        if self.logger:
            getattr(self.logger, level)(msg, *args)

    def _load_model(self) -> None:
        if not os.path.exists(self.model_path):
            return
        try:
            import pickle

            with open(self.model_path, "rb") as fh:
                self._sk_model = pickle.load(fh)
            self._log("info", "ML threat model loaded from %s", self.model_path)
        except Exception as exc:
            self._log("warning", "Could not load ML model (%s); using built-in", exc)
            self._sk_model = None

    # -- features ----------------------------------------------------------

    def extract_features(self, session: Dict[str, Any]) -> Dict[str, float]:
        """Pure feature extraction from a session dict (as produced by to_dict)."""
        raw_cmds = session.get("commands_executed") or session.get("commands") or []
        commands: List[str] = []
        for c in raw_cmds:
            if isinstance(c, dict):
                commands.append(str(c.get("command", "")))
            else:
                commands.append(str(c))

        count = len(commands)
        unique = len(set(commands))
        avg_len = (sum(len(c) for c in commands) / count) if count else 0.0

        tags = session.get("tags", []) or []
        indicators = set()
        for t in tags:
            indicators.add(str(t).split(":")[0])

        return {
            "command_count": float(count),
            "unique_ratio": float(unique / count) if count else 0.0,
            "malware_count": float(len(session.get("malware_samples", []) or [])),
            "successful_auth": 1.0 if session.get("successful_auth") else 0.0,
            "download_cmds": float(_count_signal(commands, _DOWNLOAD_TOKENS)),
            "reverse_shell_signal": float(
                _count_signal(commands, _REVERSE_SHELL_TOKENS)
            ),
            "privesc_signal": float(_count_signal(commands, _PRIVESC_TOKENS)),
            "encoded_payload_signal": float(_count_signal(commands, _ENCODED_TOKENS)),
            "persistence_signal": float(_count_signal(commands, _PERSIST_TOKENS)),
            "recon_signal": float(_count_signal(commands, _RECON_TOKENS)),
            "distinct_indicators": float(len(indicators)),
            "avg_cmd_len": float(avg_len),
        }

    def _vector(self, features: Dict[str, float]) -> List[float]:
        return [features[name] for name in FEATURE_NAMES]

    # -- scoring -----------------------------------------------------------

    def score(self, session: Dict[str, Any]) -> Dict[str, Any]:
        """Return {'score': 0..10 int, 'probability': 0..1, 'model': str,
        'features': {...}}."""
        features = self.extract_features(session)

        if self._sk_model is not None:
            try:
                vec = [self._vector(features)]
                if hasattr(self._sk_model, "predict_proba"):
                    prob = float(self._sk_model.predict_proba(vec)[0][1])
                else:
                    prob = float(self._sk_model.predict(vec)[0])
                    prob = max(0.0, min(1.0, prob))
                return {
                    "score": int(round(prob * 10)),
                    "probability": prob,
                    "model": "sklearn",
                    "features": features,
                }
            except Exception as exc:
                self._log("debug", "sklearn scoring failed (%s); using built-in", exc)

        prob = self._fallback_probability(features)
        return {
            "score": int(round(prob * 10)),
            "probability": prob,
            "model": "builtin",
            "features": features,
        }

    @staticmethod
    def _fallback_probability(features: Dict[str, float]) -> float:
        z = _FALLBACK_BIAS
        for name, weight in _FALLBACK_WEIGHTS.items():
            z += weight * features.get(name, 0.0)
        # Numerically stable logistic.
        if z >= 0:
            return 1.0 / (1.0 + math.exp(-z))
        ez = math.exp(z)
        return ez / (1.0 + ez)

    # -- offline training --------------------------------------------------

    def train(self, sessions: List[Dict[str, Any]], labels: List[int]) -> bool:
        """Train and persist a scikit-learn model from labeled sessions.

        ``labels`` are 1 (malicious/high-severity) or 0. Returns True on success,
        or False (no-op) if scikit-learn is unavailable or labels lack 2 classes.
        """
        try:
            from sklearn.ensemble import GradientBoostingClassifier
            import pickle
        except ImportError:
            self._log("warning", "scikit-learn not installed; cannot train")
            return False

        if len(set(labels)) < 2:
            self._log("warning", "training needs both classes present")
            return False

        X = [self._vector(self.extract_features(s)) for s in sessions]
        model = GradientBoostingClassifier(random_state=0)
        model.fit(X, labels)

        os.makedirs(os.path.dirname(self.model_path) or ".", exist_ok=True)
        with open(self.model_path, "wb") as fh:
            pickle.dump(model, fh)
        self._sk_model = model
        self._log("info", "Trained ML threat model on %d sessions", len(sessions))
        return True


def load_sessions_jsonl(path: str) -> List[Dict[str, Any]]:
    """Helper for training: read one session dict per line."""
    out: List[Dict[str, Any]] = []
    with open(path) as fh:
        for line in fh:
            line = line.strip()
            if line:
                out.append(json.loads(line))
    return out
