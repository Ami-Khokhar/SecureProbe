"""ClaudeProvider — Claude via OpenRouter implementation of BaseProvider.

Reads the OPENROUTER_API_KEY from the environment and uses the ``openai``
SDK pointed at OpenRouter to generate security test payloads and synthesise
structured penetration testing reports.
"""

from __future__ import annotations

import json
import logging
import os
import random
import time
from datetime import date
from typing import Any

import openai
import httpx

from .base_provider import BaseProvider
from ..models import Endpoint, Finding, ReportContent

logger = logging.getLogger(__name__)


# Default fallback payloads keyed by test type — used when the LLM call fails.
_DEFAULT_PAYLOADS: dict[str, list[str]] = {
    "misconfig": [
        "../../../etc/passwd",
        "OPTIONS",
        "X-Forwarded-For: 127.0.0.1",
    ],
    "auth": [
        "Authorization: Bearer invalid_token",
        "Authorization: Bearer eyJhbGciOiJub25lIn0.e30.",
        "",
    ],
    "data_exposure": [
        "?debug=true",
        "?verbose=1",
        "?include_internal=true",
    ],
}

_GENERIC_FALLBACK = ["test_payload_1", "test_payload_2", "test_payload_3"]


class ClaudeProvider(BaseProvider):
    """LLM provider that uses Claude via OpenRouter.

    Instantiation reads ``OPENROUTER_API_KEY`` from the environment.  All
    calls iterate through free models fetched live from OpenRouter until one
    succeeds, falling back to templates only if all are exhausted.
    """

    _OPENROUTER_MODELS_URL = "https://openrouter.ai/api/v1/models"

    def __init__(self, model: str | None = None, call_interval_s: float = 6.0) -> None:
        """Initialise the OpenRouter client.

        Args:
            model: Optional model identifier override.  When set, only that
                model is tried (no fallback chain).
            call_interval_s: Minimum seconds between successive LLM API calls.
                Defaults to 6.0s to stay within free-tier rate limits (10 req/min).
        """
        self.client = openai.OpenAI(
            api_key=os.getenv("OPENROUTER_API_KEY"),
            base_url="https://openrouter.ai/api/v1",
        )
        self.model = model  # None = use dynamic free model list
        self._free_models_cache: list[str] | None = None
        self._min_call_interval_s: float = call_interval_s
        self._last_call_time: float = 0.0

    def _get_free_models(self) -> list[str]:
        """Fetch available free models from OpenRouter, sorted by context length desc.

        Results are cached for the lifetime of this instance.  Falls back to
        an empty list on any network or parse error so callers degrade gracefully.
        """
        if self._free_models_cache is not None:
            return self._free_models_cache

        try:
            resp = httpx.get(
                self._OPENROUTER_MODELS_URL,
                headers={"Authorization": f"Bearer {os.getenv('OPENROUTER_API_KEY', '')}"},
                timeout=10,
            )
            resp.raise_for_status()
            data = resp.json().get("data", [])
            free = [
                m["id"]
                for m in data
                if str(m.get("pricing", {}).get("prompt", "1")) == "0"
                or m["id"].endswith(":free")
            ]
            # Sort largest context first as a rough capability proxy.
            free.sort(
                key=lambda mid: next(
                    (m.get("context_length", 0) for m in data if m["id"] == mid), 0
                ),
                reverse=True,
            )
            logger.info("ClaudeProvider: found %d free models on OpenRouter.", len(free))
            self._free_models_cache = free
        except Exception as exc:  # noqa: BLE001
            logger.warning(
                "ClaudeProvider: could not fetch free model list (%s: %s). "
                "No LLM fallback chain available.",
                type(exc).__name__,
                exc,
            )
            self._free_models_cache = []

        return self._free_models_cache

    def _models_to_try(self) -> list[str]:
        """Return the ordered list of models to attempt for any LLM call."""
        if self.model is not None:
            return [self.model]
        return self._get_free_models()

    def _throttle(self) -> None:
        """Enforce a minimum gap between consecutive LLM API calls.

        Sleeps for the remainder of :attr:`_min_call_interval_s` if the
        previous call completed too recently.  Updates :attr:`_last_call_time`
        to *now* before returning so the next caller measures from this point.
        """
        elapsed = time.monotonic() - self._last_call_time
        if elapsed < self._min_call_interval_s:
            wait = self._min_call_interval_s - elapsed
            logger.debug("ClaudeProvider: throttling %.1fs before next LLM call.", wait)
            time.sleep(wait)
        self._last_call_time = time.monotonic()

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def generate_payloads(self, endpoint: Endpoint, test_type: str) -> list[str]:
        """Generate contextually relevant test payloads for *endpoint*.

        Asks Claude to produce 5 payloads tailored to the given endpoint and
        test type.  The response is expected to be a JSON array of strings.

        Args:
            endpoint: The endpoint being tested.
            test_type: One of ``"misconfig"``, ``"auth"``, or
                ``"data_exposure"``.

        Returns:
            A list of payload strings.  Falls back to three generic payloads
            if the LLM call or JSON parsing fails.
        """
        prompt = (
            f"You are a security tester. "
            f"Generate 5 {test_type} test payloads for endpoint "
            f"{endpoint.method} {endpoint.path} "
            f"described as '{endpoint.description}'. "
            f"Return as a JSON array of strings with no additional commentary."
        )

        self._throttle()
        for attempt, model in enumerate(self._models_to_try()):
            try:
                response = self.client.chat.completions.create(
                    model=model,
                    max_tokens=500,
                    messages=[{"role": "user", "content": prompt}],
                )
                raw: str = (response.choices[0].message.content or "").strip()
                # Strip markdown code fences if present.
                if raw.startswith("```"):
                    raw = raw.split("```")[1]
                    if raw.startswith("json"):
                        raw = raw[4:]
                    raw = raw.strip()
                payloads: list[str] = json.loads(raw)
                if isinstance(payloads, list) and all(
                    isinstance(p, str) for p in payloads
                ):
                    return payloads
                raise ValueError("Unexpected payload format returned by LLM.")
            except openai.RateLimitError as exc:
                wait = min(2 ** attempt + random.uniform(0, 1), 60.0)
                logger.warning(
                    "ClaudeProvider.generate_payloads: rate limited on %s — sleeping %.1fs before next model.",
                    model, wait,
                )
                time.sleep(wait)
                continue
            except openai.NotFoundError as exc:
                logger.warning(
                    "ClaudeProvider.generate_payloads: model %s not found (%s) — trying next.",
                    model, exc,
                )
                continue
            except (openai.APIError, openai.APIConnectionError, ValueError, json.JSONDecodeError) as exc:
                logger.warning(
                    "ClaudeProvider.generate_payloads: LLM call failed (%s: %s) — "
                    "falling back to template payloads.",
                    type(exc).__name__,
                    exc,
                )
                break
            except Exception as exc:  # noqa: BLE001
                logger.warning(
                    "ClaudeProvider.generate_payloads: unexpected error (%s: %s) — "
                    "falling back to template payloads.",
                    type(exc).__name__,
                    exc,
                )
                break

        return _DEFAULT_PAYLOADS.get(test_type, _GENERIC_FALLBACK)

    def synthesise_report(
        self,
        findings: list[Finding],
        tested_endpoints: list[str],
    ) -> ReportContent:
        """Synthesise a structured penetration testing report from *findings*.

        Builds a prompt that lists every finding and asks Claude to return a
        JSON object with six report sections.  Falls back to
        :meth:`_template_report` if the LLM call or JSON parsing fails.

        Args:
            findings: All findings collected during the test run.
            tested_endpoints: String representations of every tested endpoint.

        Returns:
            A :class:`~securepro.models.ReportContent` with all sections
            populated.
        """
        findings_text = self._format_findings_for_prompt(findings)

        prompt = (
            "You are a security report writer. "
            "Given these security findings, write a professional penetration "
            "testing report. "
            "Return JSON with exactly these keys: "
            "cover (object), executive_summary (string), "
            "findings_narrative (array of objects), "
            "tested_surface (array of objects), "
            "methodology (string), "
            "appendix (array of objects). "
            "No additional text outside the JSON.\n\n"
            f"Tested endpoints:\n{chr(10).join(tested_endpoints) or 'None'}\n\n"
            f"Findings:\n{findings_text}"
        )

        self._throttle()
        for attempt, model in enumerate(self._models_to_try()):
            try:
                response = self.client.chat.completions.create(
                    model=model,
                    max_tokens=4000,
                    messages=[{"role": "user", "content": prompt}],
                )
                raw: str = (response.choices[0].message.content or "").strip()
                # Strip markdown code fences if present.
                if raw.startswith("```"):
                    raw = raw.split("```")[1]
                    if raw.startswith("json"):
                        raw = raw[4:]
                    raw = raw.strip()
                data: dict[str, Any] = json.loads(raw)
                return ReportContent(
                    cover=data.get("cover", {}),
                    executive_summary=data.get("executive_summary", ""),
                    findings_narrative=data.get("findings_narrative", []),
                    tested_surface=data.get("tested_surface", []),
                    methodology=data.get("methodology", ""),
                    appendix=data.get("appendix", []),
                )
            except openai.RateLimitError as exc:
                wait = min(2 ** attempt + random.uniform(0, 1), 60.0)
                logger.warning(
                    "ClaudeProvider.synthesise_report: rate limited on %s — sleeping %.1fs before next model.",
                    model, wait,
                )
                time.sleep(wait)
                continue
            except openai.NotFoundError as exc:
                logger.warning(
                    "ClaudeProvider.synthesise_report: model %s not found (%s) — trying next.",
                    model, exc,
                )
                continue
            except (openai.APIError, openai.APIConnectionError, ValueError, json.JSONDecodeError) as exc:
                logger.warning(
                    "ClaudeProvider.synthesise_report: LLM call failed (%s: %s) — "
                    "falling back to template report. [LLM_FALLBACK]",
                    type(exc).__name__,
                    exc,
                )
                break
            except Exception as exc:  # noqa: BLE001
                logger.warning(
                    "ClaudeProvider.synthesise_report: unexpected error (%s: %s) — "
                    "falling back to template report. [LLM_FALLBACK]",
                    type(exc).__name__,
                    exc,
                )
                break

        return self._template_report(findings, tested_endpoints)

    def generate_injection_payloads(self, endpoint: Endpoint) -> dict[str, list[str]]:
        """Generate SQL, reflected-XSS, and command-injection payloads in a single LLM call.

        Replaces three separate :meth:`generate_payloads` calls in
        :class:`~securepro.testers.injection_tester.InjectionTester` with one
        combined request, cutting LLM API usage by 66% per endpoint.

        Args:
            endpoint: The endpoint being tested.

        Returns:
            Dict with keys ``"sql"``, ``"xss_reflected"``, and ``"command"``,
            each mapping to a list of payload strings.  Falls back to
            :data:`_DEFAULT_PAYLOADS` entries for any missing key.
        """
        fallback = {
            "sql": ["' OR '1'='1", "'; --", "1' AND SLEEP(5)--"],
            "xss_reflected": ["<img src=x id=securepro-xss>", "<svg onload=alert(1)>"],
            "command": ["$(sleep 5)", "; sleep 5;", "| sleep 5"],
        }

        prompt = (
            "You are a security tester generating NON-DESTRUCTIVE probe payloads. "
            f"Generate injection test payloads for endpoint {endpoint.method} {endpoint.path} "
            f"described as '{endpoint.description}'. "
            "Return a JSON object with exactly three keys: "
            "\"sql\" (5-8 SQL injection payloads — use error-based or time-delay probes "
            "like SLEEP/pg_sleep/WAITFOR; NO DROP, DELETE, TRUNCATE, or INSERT statements), "
            "\"xss_reflected\" (5-8 reflected XSS payloads — use <img>, <svg>, <body> tags "
            "with event handlers; NO <script> tags and NO javascript: URIs), "
            "\"command\" (5-8 OS command injection payloads — use sleep-based timing probes "
            "like 'sleep 5' or 'ping -c 4 127.0.0.1'; NO file reads, NO /etc/passwd, "
            "NO rm/del/format commands). "
            "Values must be JSON arrays of strings. Return JSON only, no commentary."
        )

        self._throttle()
        for attempt, model in enumerate(self._models_to_try()):
            try:
                response = self.client.chat.completions.create(
                    model=model,
                    max_tokens=800,
                    messages=[{"role": "user", "content": prompt}],
                )
                raw: str = (response.choices[0].message.content or "").strip()
                if raw.startswith("```"):
                    raw = raw.split("```")[1].removeprefix("json").strip()
                data: dict[str, Any] = json.loads(raw)
                result: dict = {}
                for key in ("sql", "xss_reflected", "command"):
                    val = data.get(key, [])
                    if isinstance(val, list) and all(isinstance(p, str) for p in val):
                        result[key] = val
                    else:
                        result[key] = fallback[key]
                return result
            except openai.RateLimitError:
                wait = min(2 ** attempt + random.uniform(0, 1), 60.0)
                logger.warning(
                    "ClaudeProvider.generate_injection_payloads: rate limited on %s — sleeping %.1fs.",
                    model, wait,
                )
                time.sleep(wait)
                continue
            except openai.NotFoundError as exc:
                logger.warning(
                    "ClaudeProvider.generate_injection_payloads: model %s not found (%s) — trying next.",
                    model, exc,
                )
                continue
            except (openai.APIError, openai.APIConnectionError, ValueError, json.JSONDecodeError) as exc:
                logger.warning(
                    "ClaudeProvider.generate_injection_payloads: LLM call failed (%s: %s) — using defaults.",
                    type(exc).__name__, exc,
                )
                break
            except Exception as exc:  # noqa: BLE001
                logger.warning(
                    "ClaudeProvider.generate_injection_payloads: unexpected error (%s: %s) — using defaults.",
                    type(exc).__name__, exc,
                )
                break

        return fallback

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _format_findings_for_prompt(findings: list[Finding]) -> str:
        """Render *findings* as a human-readable block for inclusion in a prompt."""
        if not findings:
            return "No findings."
        lines: list[str] = []
        for i, f in enumerate(findings, start=1):
            lines.append(
                f"{i}. [{f.severity.upper()}] {f.title}\n"
                f"   Endpoint: {f.affected_endpoint}\n"
                f"   Description: {f.description}\n"
                f"   Recommendation: {f.recommendation}"
            )
        return "\n\n".join(lines)

    @staticmethod
    def _template_report(
        findings: list[Finding],
        tested_endpoints: list[str],
    ) -> ReportContent:
        """Build a minimal template-based report without LLM involvement.

        Used as a fallback when the LLM call fails.

        Args:
            findings: All findings collected during the test run.
            tested_endpoints: String representations of every tested endpoint.

        Returns:
            A :class:`~securepro.models.ReportContent` populated from
            deterministic templates.
        """
        today = date.today().isoformat()

        # Count findings by severity.
        severity_counts: dict[str, int] = {}
        for f in findings:
            severity_counts[f.severity] = severity_counts.get(f.severity, 0) + 1

        severity_summary = ", ".join(
            f"{count} {sev}" for sev, count in sorted(severity_counts.items())
        )
        total = len(findings)

        cover: dict[str, Any] = {
            "agent": "SecureProbe",
            "target": "Unknown",
            "date": today,
            "risk_rating": "See findings",
        }

        executive_summary = (
            f"SecureProbe identified {total} finding(s) across the tested surface. "
            f"Breakdown by severity: {severity_summary or 'none'}. "
            "Refer to the findings narrative for detailed descriptions and "
            "remediation guidance."
        )

        findings_narrative: list[dict[str, Any]] = [
            {
                "title": f.title,
                "severity": f.severity,
                "description": f.description,
                "recommendation": f.recommendation,
                "affected_endpoint": f.affected_endpoint,
            }
            for f in findings
        ]

        tested_surface: list[dict[str, Any]] = [
            {"endpoint": ep} for ep in tested_endpoints
        ]

        methodology = (
            "SecureProbe performs automated black-box and grey-box security "
            "testing across three categories: misconfiguration detection, "
            "authentication and authorisation bypass, and sensitive data "
            "exposure. Each endpoint is probed with contextually generated "
            "payloads and the responses are analysed for indicators of "
            "vulnerability."
        )

        return ReportContent(
            cover=cover,
            executive_summary=executive_summary,
            findings_narrative=findings_narrative,
            tested_surface=tested_surface,
            methodology=methodology,
            appendix=[],
        )
