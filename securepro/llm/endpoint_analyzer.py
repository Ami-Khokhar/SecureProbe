"""EndpointAnalyzer — LLM-powered pre-scan intelligence layer.

Analyses discovered endpoints using Claude to classify sensitivity,
extract dangerous fields, identify injection candidates, and build
a per-endpoint testing recommendation matrix.  Results are cached so
repeated runs against the same codebase skip the LLM call entirely.

Two passes:
  Pass 1 (sensitivity): Classify each endpoint as low/medium/high/critical,
      assign data categories, and summarise business logic.
  Pass 2 (parameters):  For high/critical endpoints, extract owner-check
      quality, dangerous response fields, injectable parameters, and
      attack scenarios.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
from pathlib import Path
from typing import TYPE_CHECKING

from .base_provider import BaseProvider
from ..models import Endpoint, EnhancedEndpoint, OwnerCheckInfo

if TYPE_CHECKING:
    pass

logger = logging.getLogger(__name__)


# ── Prompts ──────────────────────────────────────────────────────────────────

_SENSITIVITY_PROMPT = """\
You are a security architect.  Given the following API endpoint and optional \
source-code context, classify it.

Endpoint: {method} {path}
Auth required: {auth_required}
Description: {description}
{context_block}

Return a JSON object with exactly these keys:
- "sensitivity_level": one of "low", "medium", "high", "critical"
- "data_categories": array of strings (e.g. ["pii","financial","public","auth","health","internal"])
- "business_logic": one-sentence summary of what this endpoint does

Rules:
- Endpoints handling passwords, tokens, payments, SSN, or health data → critical
- Endpoints returning user profiles, emails, phone numbers → high
- Internal/admin endpoints → high
- Public read-only endpoints (products, docs) → low
- Everything else → medium

Return JSON only.  No commentary.
"""

_PARAMETERS_PROMPT = """\
You are a security architect performing a deep analysis of a high-value API endpoint.

Endpoint: {method} {path}
Auth required: {auth_required}
Description: {description}
Sensitivity: {sensitivity_level}
Data categories: {data_categories}
{context_block}

Analyse and return a JSON object with exactly these keys:

- "owner_check": object with keys "exists" (bool), "quality" ("good"|"weak"|"missing"), "description" (string or null)
- "dangerous_fields": array of field names that should NOT appear in the response (e.g. ["password_hash","ssn","admin_flag"])
- "injection_candidates": array of parameter/field names vulnerable to injection (e.g. ["search","comment"])
- "attack_scenarios": array of 1-3 short attack scenario descriptions
- "requires_testing": object mapping tester names to booleans:
    "misconfig": true (always)
    "auth": true if auth_required
    "data_exposure": true if sensitivity is high/critical
    "rate_limiting": true if POST or sensitive
    "idor": true if endpoint accesses user-owned resources
    "injection": true if there are injectable parameters
    "dom_xss": false (unless endpoint returns HTML)

Return JSON only.  No commentary.
"""


class EndpointAnalyzer:
    """Enriches raw Endpoint objects with LLM-derived security intelligence.

    Args:
        provider: An instantiated :class:`BaseProvider` (e.g. ClaudeProvider).
        cache_enabled: Whether to persist analysis results to disk.
        cache_dir: Directory for the cache file.
        context: Free-form business context supplied by the user.
    """

    def __init__(
        self,
        provider: BaseProvider,
        cache_enabled: bool = True,
        cache_dir: str = ".securepro_cache",
        context: str = "",
    ) -> None:
        self._provider = provider
        self._cache_enabled = cache_enabled
        self._cache_dir = cache_dir
        self._context = context

    # ── Public API ────────────────────────────────────────────────────────

    def analyze(
        self,
        endpoints: list[Endpoint],
        codebase_context: str = "",
    ) -> list[EnhancedEndpoint]:
        """Run both passes and return fully enriched endpoints.

        If a cache hit is found for the given endpoint list + context,
        the cached result is returned immediately.

        Args:
            endpoints: Plain endpoints discovered by StaticAnalyzer.
            codebase_context: Optional source-code snippets or README text
                for additional context.

        Returns:
            List of :class:`EnhancedEndpoint` with all fields populated.
        """
        if not endpoints:
            return []

        cache_key = self._compute_cache_key(endpoints, codebase_context)

        # Try cache
        if self._cache_enabled:
            cached = self._load_cache(cache_key)
            if cached is not None:
                logger.info(
                    "EndpointAnalyzer: loaded %d cached analyses.", len(cached)
                )
                return cached

        # Pass 1: sensitivity
        enhanced = self._pass_sensitivity(endpoints, codebase_context)

        # Pass 2: parameters (only for high/critical)
        enhanced = self._pass_parameters(enhanced, codebase_context)

        # Ensure all endpoints have a requires_testing dict with defaults
        for ep in enhanced:
            if not ep.requires_testing:
                ep.requires_testing = self._default_requires_testing(ep)

        # Save cache
        if self._cache_enabled:
            self._save_cache(cache_key, enhanced)

        return enhanced

    # ── Pass 1: Sensitivity ───────────────────────────────────────────────

    def _pass_sensitivity(
        self,
        endpoints: list[Endpoint],
        codebase_context: str,
    ) -> list[EnhancedEndpoint]:
        """Classify each endpoint's sensitivity via a single LLM call per endpoint."""
        results: list[EnhancedEndpoint] = []

        for ep in endpoints:
            enhanced = EnhancedEndpoint.from_endpoint(ep)
            context_block = f"Business context: {self._context}\n{codebase_context}" if (self._context or codebase_context) else ""

            prompt = _SENSITIVITY_PROMPT.format(
                method=ep.method,
                path=ep.path,
                auth_required=ep.auth_required,
                description=ep.description,
                context_block=context_block,
            )

            try:
                data = self._call_llm_json(prompt, max_tokens=300)
                enhanced.sensitivity_level = data.get("sensitivity_level", "medium")
                enhanced.data_categories = data.get("data_categories", [])
                enhanced.business_logic = data.get("business_logic", "")
                logger.debug(
                    "EndpointAnalyzer Pass 1: %s %s → %s",
                    ep.method, ep.path, enhanced.sensitivity_level,
                )
            except Exception as exc:
                logger.warning(
                    "EndpointAnalyzer Pass 1 failed for %s %s: %s — using defaults.",
                    ep.method, ep.path, exc,
                )

            results.append(enhanced)

        return results

    # ── Pass 2: Parameters ────────────────────────────────────────────────

    def _pass_parameters(
        self,
        endpoints: list[EnhancedEndpoint],
        codebase_context: str,
    ) -> list[EnhancedEndpoint]:
        """Extract deep parameter intelligence for high/critical endpoints."""
        for ep in endpoints:
            if ep.sensitivity_level not in ("high", "critical"):
                # Low/medium endpoints get default requires_testing
                ep.requires_testing = self._default_requires_testing(ep)
                continue

            context_block = f"Business context: {self._context}\n{codebase_context}" if (self._context or codebase_context) else ""

            prompt = _PARAMETERS_PROMPT.format(
                method=ep.method,
                path=ep.path,
                auth_required=ep.auth_required,
                description=ep.description,
                sensitivity_level=ep.sensitivity_level,
                data_categories=", ".join(ep.data_categories),
                context_block=context_block,
            )

            try:
                data = self._call_llm_json(prompt, max_tokens=600)

                # Owner check
                oc = data.get("owner_check")
                if isinstance(oc, dict):
                    ep.owner_check = OwnerCheckInfo(
                        exists=oc.get("exists", False),
                        quality=oc.get("quality", "unknown"),
                        description=oc.get("description"),
                    )

                ep.dangerous_fields = data.get("dangerous_fields", [])
                ep.injection_candidates = data.get("injection_candidates", [])
                ep.attack_scenarios = data.get("attack_scenarios", [])

                rt = data.get("requires_testing", {})
                if isinstance(rt, dict):
                    ep.requires_testing = rt
                else:
                    ep.requires_testing = self._default_requires_testing(ep)

                logger.debug(
                    "EndpointAnalyzer Pass 2: %s %s — %d dangerous fields, %d injection candidates",
                    ep.method, ep.path,
                    len(ep.dangerous_fields), len(ep.injection_candidates),
                )
            except Exception as exc:
                logger.warning(
                    "EndpointAnalyzer Pass 2 failed for %s %s: %s — using defaults.",
                    ep.method, ep.path, exc,
                )
                ep.requires_testing = self._default_requires_testing(ep)

        return endpoints

    # ── LLM call helper ───────────────────────────────────────────────────

    def _call_llm_json(self, prompt: str, max_tokens: int = 500) -> dict:
        """Send a prompt to the LLM provider and parse the JSON response.

        Uses the provider's internal model selection and throttling.

        Returns:
            Parsed JSON dict from the LLM response.

        Raises:
            ValueError: If the response cannot be parsed as JSON.
        """
        import openai

        self._provider._throttle()
        for attempt, model in enumerate(self._provider._models_to_try()):
            try:
                response = self._provider.client.chat.completions.create(
                    model=model,
                    max_tokens=max_tokens,
                    messages=[{"role": "user", "content": prompt}],
                )
                raw = (response.choices[0].message.content or "").strip()

                # Strip markdown code fences
                if raw.startswith("```"):
                    raw = raw.split("```")[1]
                    if raw.startswith("json"):
                        raw = raw[4:]
                    raw = raw.strip()

                data = json.loads(raw)
                if isinstance(data, dict):
                    return data
                raise ValueError(f"Expected JSON object, got {type(data).__name__}")
            except openai.RateLimitError:
                import random
                import time
                wait = min(2 ** attempt + random.uniform(0, 1), 60.0)
                logger.warning("EndpointAnalyzer: rate limited on %s — sleeping %.1fs.", model, wait)
                time.sleep(wait)
                continue
            except openai.NotFoundError:
                logger.warning("EndpointAnalyzer: model %s not found — trying next.", model)
                continue
            except (json.JSONDecodeError, ValueError) as exc:
                logger.warning("EndpointAnalyzer: JSON parse failed (%s) — trying next model.", exc)
                continue

        raise ValueError("All LLM models exhausted — could not get valid JSON response.")

    # ── Defaults ──────────────────────────────────────────────────────────

    @staticmethod
    def _default_requires_testing(ep: EnhancedEndpoint) -> dict[str, bool]:
        """Build a conservative requires_testing dict from endpoint metadata."""
        return {
            "misconfig": True,
            "auth": ep.auth_required,
            "data_exposure": ep.sensitivity_level in ("high", "critical"),
            "rate_limiting": ep.method.upper() in ("POST", "PUT", "PATCH", "DELETE"),
            "idor": ep.auth_required,
            "injection": True,  # conservative: test by default
            "dom_xss": False,
        }

    # ── Caching ───────────────────────────────────────────────────────────

    def _compute_cache_key(self, endpoints: list[Endpoint], context: str) -> str:
        """Compute a deterministic cache key from the endpoint list + context."""
        content = json.dumps(
            [{"path": ep.path, "method": ep.method, "auth": ep.auth_required} for ep in endpoints]
            + [{"context": self._context, "codebase_context": context}],
            sort_keys=True,
        )
        return hashlib.md5(content.encode()).hexdigest()

    def _cache_path(self, key: str) -> Path:
        """Return the file path for a given cache key."""
        cache_dir = Path(self._cache_dir)
        return cache_dir / f"endpoint_analysis_{key}.json"

    def _load_cache(self, key: str) -> list[EnhancedEndpoint] | None:
        """Load cached analysis results if available."""
        path = self._cache_path(key)
        if not path.exists():
            return None

        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
            results = []
            for item in raw:
                oc_data = item.get("owner_check")
                owner_check = None
                if isinstance(oc_data, dict):
                    owner_check = OwnerCheckInfo(
                        exists=oc_data.get("exists", False),
                        quality=oc_data.get("quality", "unknown"),
                        description=oc_data.get("description"),
                    )
                results.append(EnhancedEndpoint(
                    path=item["path"],
                    method=item["method"],
                    auth_required=item.get("auth_required", False),
                    description=item.get("description", ""),
                    sensitivity_level=item.get("sensitivity_level", "medium"),
                    data_categories=item.get("data_categories", []),
                    business_logic=item.get("business_logic", ""),
                    owner_check=owner_check,
                    dangerous_fields=item.get("dangerous_fields", []),
                    injection_candidates=item.get("injection_candidates", []),
                    attack_scenarios=item.get("attack_scenarios", []),
                    requires_testing=item.get("requires_testing", {}),
                ))
            return results
        except Exception as exc:
            logger.warning("EndpointAnalyzer: cache load failed (%s) — running fresh analysis.", exc)
            return None

    def _save_cache(self, key: str, endpoints: list[EnhancedEndpoint]) -> None:
        """Persist analysis results to a JSON file."""
        path = self._cache_path(key)
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            data = []
            for ep in endpoints:
                item = {
                    "path": ep.path,
                    "method": ep.method,
                    "auth_required": ep.auth_required,
                    "description": ep.description,
                    "sensitivity_level": ep.sensitivity_level,
                    "data_categories": ep.data_categories,
                    "business_logic": ep.business_logic,
                    "dangerous_fields": ep.dangerous_fields,
                    "injection_candidates": ep.injection_candidates,
                    "attack_scenarios": ep.attack_scenarios,
                    "requires_testing": ep.requires_testing,
                }
                if ep.owner_check:
                    item["owner_check"] = {
                        "exists": ep.owner_check.exists,
                        "quality": ep.owner_check.quality,
                        "description": ep.owner_check.description,
                    }
                data.append(item)
            path.write_text(json.dumps(data, indent=2), encoding="utf-8")
            logger.info("EndpointAnalyzer: cached %d analyses to %s", len(data), path)
        except Exception as exc:
            logger.warning("EndpointAnalyzer: cache save failed: %s", exc)
