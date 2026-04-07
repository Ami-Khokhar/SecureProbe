"""Config loader — reads securepro.yml and merges CLI overrides into RunConfig."""

from __future__ import annotations

import sys
from typing import Any

import yaml
from pydantic import ValidationError

from .models import RunConfig


class ConfigLoader:
    """Loads and validates a SecureProbe YAML configuration file.

    CLI-supplied overrides are merged on top of the YAML values before
    Pydantic validation occurs, so command-line flags always win.
    """

    @staticmethod
    def load(path: str, overrides: dict[str, Any] | None = None) -> RunConfig:
        """Parse *path* as YAML, apply *overrides*, and return a validated :class:`RunConfig`.

        Args:
            path: Filesystem path to the ``securepro.yml`` configuration file.
            overrides: Optional dictionary of key/value pairs to merge on top
                of the YAML data.  Only keys whose value is not ``None`` are
                applied, so callers may safely pass a dict that includes
                un-set CLI flags.

        Returns:
            A fully validated :class:`~securepro.models.RunConfig` instance.

        Raises:
            SystemExit(2): If the file cannot be opened, is not valid YAML, or
                the merged data fails Pydantic validation.
        """
        # ── 1. Read the YAML file ──────────────────────────────────────────────
        try:
            with open(path, "r", encoding="utf-8") as fh:
                raw: dict[str, Any] = yaml.safe_load(fh) or {}
        except FileNotFoundError:
            print(
                f"securepro: config file not found: {path}",
                file=sys.stderr,
            )
            sys.exit(2)
        except yaml.YAMLError as exc:
            print(
                f"securepro: failed to parse YAML config ({path}): {exc}",
                file=sys.stderr,
            )
            sys.exit(2)

        # ── 2. Merge CLI overrides (non-None values win) ───────────────────────
        if overrides:
            for key, value in overrides.items():
                if value is not None:
                    raw[key] = value

        # ── 2.5 Normalise multi-target config ────────────────────────────────────
        # If top-level 'base_url' exists but 'targets' is empty/absent, promote
        # it to a single-element targets list with label "default".
        if raw.get("base_url") and not raw.get("targets"):
            target_entry: dict[str, Any] = {
                "base_url": raw["base_url"],
                "label": "default",
                "signup_endpoint": raw.get("signup_endpoint", "/api/auth/signup"),
                "routes": raw.get("routes", []),
                "codebase_path": raw.get("codebase_path"),
            }
            if raw.get("auth"):
                target_entry["auth"] = raw["auth"]
            raw["targets"] = [target_entry]
        # If targets array is provided, validate each entry has base_url
        elif raw.get("targets"):
            for i, target in enumerate(raw["targets"]):
                if not isinstance(target, dict) or not target.get("base_url"):
                    print(f"securepro: targets[{i}] is missing required 'base_url'", file=sys.stderr)
                    sys.exit(2)

        # ── 3. Validate via Pydantic ───────────────────────────────────────────
        try:
            config = RunConfig(**raw)
        except ValidationError as exc:
            print(
                f"securepro: invalid configuration:\n{exc}",
                file=sys.stderr,
            )
            sys.exit(2)

        return config
