"""StaticAnalyzer — parses route manifests and codebases to extract API endpoint definitions.

Walks the given codebase path, identifies route registrations in popular
frameworks (Express/Node.js, FastAPI/Python, Next.js), and produces an
EndpointMap.  Parse warnings are collected for any files or patterns that
could not be resolved unambiguously.

Supported modes
---------------
- Route manifest  : caller supplies a list[dict] of route configs.
- Codebase        : caller supplies a path; framework is auto-detected.
- Combined        : both supplied; results are merged and deduplicated.
"""

from __future__ import annotations

import glob
import logging
import os
import re
from pathlib import Path
from typing import Literal

from .models import EndpointMap, Endpoint, EnhancedEndpoint, RunConfig

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Regex patterns — Express (JS / TS)
# ---------------------------------------------------------------------------

# Matches:  router.get('/path', ...)  app.post('/path', ...)  app.use('/path', router)
_EXPRESS_ROUTE_RE = re.compile(
    r"""
    (?:router|app)           # object name
    \s*\.\s*                 # dot accessor (whitespace tolerated)
    (get|post|put|patch|delete|head|options|all|use)  # method
    \s*\(\s*                 # opening paren
    (['"`])                  # quote style (captured for back-reference workaround)
    (/[^'"`]*)               # path starting with /
    \2                       # matching closing quote
    """,
    re.VERBOSE | re.IGNORECASE,
)

# Auth-middleware keywords that appear inline with the route definition
_EXPRESS_AUTH_KEYWORDS_RE = re.compile(
    r"\b(authenticate|requireAuth|authMiddleware|isAuthenticated|verifyToken|checkAuth)\b",
    re.IGNORECASE,
)

# ---------------------------------------------------------------------------
# Regex patterns — FastAPI (Python)
# ---------------------------------------------------------------------------

# Matches:  @router.get("/path")  @app.post("/path", ...)  @router.put("/path", response_model=...)
_FASTAPI_DECORATOR_RE = re.compile(
    r"""
    @                        # decorator symbol
    (?:router|app)           # object name
    \s*\.\s*                 # dot accessor
    (get|post|put|patch|delete|head|options)  # method
    \s*\(\s*                 # opening paren
    (['"])                   # quote style
    (/[^'"]*?)               # path starting with /
    \2                       # matching closing quote
    """,
    re.VERBOSE | re.IGNORECASE,
)

# Matches Depends(get_current_user) or Depends(get_current_active_user) etc.
_FASTAPI_AUTH_DEP_RE = re.compile(
    r"Depends\s*\(\s*(?:get_current_user|get_current_active_user|require_user|current_user)\s*\)",
    re.IGNORECASE,
)

# Fallback: any Depends(...auth...) pattern
_FASTAPI_AUTH_DEP_BROAD_RE = re.compile(
    r"Depends\s*\(\s*\w*(?:auth|user|token|jwt)\w*\s*\)",
    re.IGNORECASE,
)

# ---------------------------------------------------------------------------
# Comment-stripping helper
# ---------------------------------------------------------------------------

def _strip_js_line_comment(line: str) -> str:
    """Return *line* with everything from the first bare ``//`` removed.

    Skips ``//`` that appear inside single- or double-quoted string literals,
    preventing false negatives on paths like ``"/api/path"`` while correctly
    stripping trailing comments such as ``// old auth: requireAuth()``.
    """
    in_single = in_double = False
    i = 0
    while i < len(line):
        ch = line[i]
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "/" and not in_single and not in_double and line[i : i + 2] == "//":
            return line[:i]
        i += 1
    return line


# ---------------------------------------------------------------------------
# Next.js helpers
# ---------------------------------------------------------------------------

# Pages router:  pages/api/**/*.{js,ts,jsx,tsx}
# App router  :  app/api/**/route.{js,ts}
_NEXTJS_PAGES_GLOB = "pages/api/**/*"
_NEXTJS_APP_GLOB = "app/api/**/route.*"

# Named-export HTTP methods in app-router files
_NEXTJS_EXPORT_METHOD_RE = re.compile(
    r"export\s+(?:async\s+)?function\s+(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b",
)

# Default-export handler (pages router — handles any method at runtime, treat as ANY)
_NEXTJS_DEFAULT_EXPORT_RE = re.compile(
    r"export\s+default\s+(?:async\s+)?function\s+\w+",
)

# Dynamic segment:  [param]  →  :param   [[...param]]  →  :param*
_NEXTJS_DYNAMIC_SEGMENT_RE = re.compile(r"\[\[?\.\.\.([\w]+)\]\]?|\[([\w]+)\]")


class StaticAnalyzer:
    """Scans source code and/or a route manifest to discover API routes and
    build an :class:`~securepro.models.EndpointMap`.

    Parameters
    ----------
    config:
        A :class:`~securepro.models.RunConfig` instance.  The analyzer uses
        ``config.routes`` and ``config.codebase_path`` to decide which parsing
        mode(s) to activate.
    """

    def __init__(self, config: RunConfig) -> None:
        self._config = config

    # ------------------------------------------------------------------
    # Public entry point
    # ------------------------------------------------------------------

    def build_endpoint_map(self) -> EndpointMap:
        """Main entry point.

        Decides parsing mode based on which fields of ``RunConfig`` are
        populated:

        - routes only        → ``source="routes"``
        - codebase_path only → ``source="codebase"``  (framework auto-detected)
        - both               → ``source="combined"``  (merged + deduplicated)

        Returns an empty :class:`EndpointMap` (with a warning) rather than
        raising if a :exc:`FileNotFoundError` or :exc:`PermissionError` is
        encountered at the top level.

        Returns
        -------
        EndpointMap
            All discovered endpoints plus any accumulated parse warnings.
        """
        routes_config = self._config.routes  # list[RouteConfig]
        codebase_path = self._config.codebase_path

        all_endpoints: list[Endpoint] = []
        all_warnings: list[str] = []
        source: Literal["codebase", "routes", "combined"]

        has_routes = bool(routes_config)
        has_codebase = bool(codebase_path)

        try:
            if has_routes:
                manifest_endpoints = self._parse_route_manifest(
                    [r.model_dump() for r in routes_config]
                )
                all_endpoints.extend(manifest_endpoints)

            if has_codebase:
                assert codebase_path is not None  # narrowing for type-checker
                cb_endpoints, cb_warnings = self._parse_codebase(codebase_path)
                all_endpoints.extend(cb_endpoints)
                all_warnings.extend(cb_warnings)

        except (FileNotFoundError, PermissionError) as exc:
            msg = f"StaticAnalyzer.build_endpoint_map: filesystem error — {exc}"
            logger.warning(msg)
            all_warnings.append(msg)
            # Return whatever we have collected so far (may be empty).

        if has_routes and has_codebase:
            source = "combined"
            all_endpoints = self._deduplicate(all_endpoints)
        elif has_routes:
            source = "routes"
        else:
            source = "codebase"

        # ── Optional LLM enrichment ─────────────────────────────────────
        llm_analysis_cfg = getattr(self._config, "llm_analysis", None)
        if llm_analysis_cfg and llm_analysis_cfg.enabled and all_endpoints:
            try:
                from .llm.endpoint_analyzer import EndpointAnalyzer
                from .llm.claude_provider import ClaudeProvider

                provider = ClaudeProvider(
                    call_interval_s=self._config.llm_call_interval_ms / 1000,
                )
                analyzer = EndpointAnalyzer(
                    provider=provider,
                    cache_enabled=llm_analysis_cfg.cache,
                    cache_dir=llm_analysis_cfg.cache_dir,
                    context=llm_analysis_cfg.context,
                )
                enhanced = analyzer.analyze(all_endpoints)
                logger.info(
                    "LLM endpoint analysis complete: %d endpoint(s) enriched.",
                    len(enhanced),
                )
                all_endpoints = enhanced  # type: ignore[assignment]
            except Exception as exc:
                logger.warning(
                    "LLM endpoint analysis failed (%s) — proceeding with basic endpoints.",
                    exc,
                )

        return EndpointMap(
            endpoints=all_endpoints,
            source=source,
            parse_warnings=all_warnings,
        )

    # ------------------------------------------------------------------
    # Route manifest parser
    # ------------------------------------------------------------------

    def _parse_route_manifest(self, routes: list[dict]) -> list[Endpoint]:
        """Parse a list of raw route config dicts into :class:`Endpoint` objects.

        Each dict is expected to contain at minimum ``path`` and ``method``.
        ``auth_required`` and ``description`` are optional.  Entries that are
        missing required keys are skipped with a logged warning.

        Parameters
        ----------
        routes:
            Raw route config dictionaries (e.g., from ``RunConfig.routes``
            after calling ``.model_dump()``).

        Returns
        -------
        list[Endpoint]
        """
        endpoints: list[Endpoint] = []

        for idx, route in enumerate(routes):
            if not isinstance(route, dict):
                logger.warning(
                    "Route manifest entry %d is not a dict (got %s); skipping.",
                    idx,
                    type(route).__name__,
                )
                continue

            path = route.get("path")
            method = route.get("method")

            if not path or not isinstance(path, str):
                logger.warning(
                    "Route manifest entry %d missing valid 'path'; skipping: %r",
                    idx,
                    route,
                )
                continue

            if not method or not isinstance(method, str):
                logger.warning(
                    "Route manifest entry %d missing valid 'method'; skipping: %r",
                    idx,
                    route,
                )
                continue

            auth_required = bool(route.get("auth_required", False))
            description = str(route.get("description", ""))

            endpoints.append(
                Endpoint(
                    path=path.strip(),
                    method=method.strip().upper(),
                    auth_required=auth_required,
                    description=description,
                )
            )

        return endpoints

    # ------------------------------------------------------------------
    # Codebase dispatcher
    # ------------------------------------------------------------------

    def _parse_codebase(self, codebase_path: str) -> tuple[list[Endpoint], list[str]]:
        """Auto-detect framework(s) present in *codebase_path* and delegate.

        Detection heuristics (non-exclusive — multiple can be active):

        - ``.js`` / ``.ts`` files → try Express
        - ``pages/api`` or ``app/api`` directory → try Next.js
        - ``.py`` files            → try FastAPI

        Returns
        -------
        tuple[list[Endpoint], list[str]]
            Discovered endpoints and accumulated parse warnings.
        """
        endpoints: list[Endpoint] = []
        warnings: list[str] = []

        root = Path(codebase_path)
        if not root.exists():
            msg = f"codebase_path does not exist: {codebase_path}"
            logger.warning(msg)
            warnings.append(msg)
            return endpoints, warnings

        # Detect presence of JS/TS files
        try:
            has_js = bool(list(root.rglob("*.js")) or list(root.rglob("*.ts")))
        except (FileNotFoundError, PermissionError) as exc:
            msg = f"StaticAnalyzer: cannot scan for JS/TS files in {codebase_path}: {exc}"
            logger.warning(msg)
            warnings.append(msg)
            has_js = False
        # Detect Next.js by pages/api or app/api directories
        try:
            has_nextjs = (root / "pages" / "api").is_dir() or (root / "app" / "api").is_dir()
        except (FileNotFoundError, PermissionError):
            has_nextjs = False
        # Detect Python files
        try:
            has_py = bool(list(root.rglob("*.py")))
        except (FileNotFoundError, PermissionError) as exc:
            msg = f"StaticAnalyzer: cannot scan for Python files in {codebase_path}: {exc}"
            logger.warning(msg)
            warnings.append(msg)
            has_py = False

        if has_nextjs:
            ep, ws = self._parse_nextjs_routes(codebase_path)
            endpoints.extend(ep)
            warnings.extend(ws)
        elif has_js:
            # Only run Express parser when not a Next.js project to avoid
            # double-counting.  Next.js already handles JS/TS files.
            ep, ws = self._parse_express_routes(codebase_path)
            endpoints.extend(ep)
            warnings.extend(ws)

        if has_py:
            ep, ws = self._parse_fastapi_routes(codebase_path)
            endpoints.extend(ep)
            warnings.extend(ws)

        return endpoints, warnings

    # ------------------------------------------------------------------
    # Express parser
    # ------------------------------------------------------------------

    def _parse_express_routes(
        self, codebase_path: str
    ) -> tuple[list[Endpoint], list[str]]:
        """Extract Express/Node.js routes from ``.js`` and ``.ts`` files.

        Scans every ``.js`` and ``.ts`` file under *codebase_path* for
        ``router.<method>()`` / ``app.<method>()`` / ``app.use()`` calls.
        Auth requirement is inferred when an auth-middleware keyword appears on
        the same line as the route definition.

        Parameters
        ----------
        codebase_path:
            Absolute or relative path to the root of the codebase.

        Returns
        -------
        tuple[list[Endpoint], list[str]]
            (endpoints, warnings)
        """
        endpoints: list[Endpoint] = []
        warnings: list[str] = []
        root = Path(codebase_path)

        js_files: list[Path] = list(root.rglob("*.js")) + list(root.rglob("*.ts"))

        for filepath in js_files:
            try:
                content = filepath.read_text(encoding="utf-8", errors="replace")
            except (FileNotFoundError, PermissionError) as exc:
                msg = f"Express parser: cannot read {filepath}: {exc}"
                logger.warning(msg)
                warnings.append(msg)
                continue

            lines = content.splitlines()
            for lineno, line in enumerate(lines, start=1):
                for match in _EXPRESS_ROUTE_RE.finditer(line):
                    raw_method = match.group(1).upper()
                    path = match.group(3).strip()

                    # Normalise `use` → treat as middleware mount; skip unless
                    # there is a clear path (i.e. it looks like a sub-router mount)
                    if raw_method == "USE":
                        # Record the mount point but mark method as "*"
                        method = "*"
                    else:
                        method = raw_method

                    # Infer auth from same line (strip // comments to avoid false positives)
                    auth_required = bool(_EXPRESS_AUTH_KEYWORDS_RE.search(_strip_js_line_comment(line)))

                    # If not on the same line, look at the surrounding ~5 lines
                    # for auth keywords (captures multi-line route definitions)
                    if not auth_required:
                        context_start = max(0, lineno - 1)
                        context_end = min(len(lines), lineno + 4)
                        context = "\n".join(
                            _strip_js_line_comment(l) for l in lines[context_start:context_end]
                        )
                        auth_required = bool(_EXPRESS_AUTH_KEYWORDS_RE.search(context))

                    endpoints.append(
                        Endpoint(
                            path=path,
                            method=method,
                            auth_required=auth_required,
                            description=f"Express route in {filepath.relative_to(root)}:{lineno}",
                        )
                    )

        return endpoints, warnings

    # ------------------------------------------------------------------
    # FastAPI parser
    # ------------------------------------------------------------------

    def _parse_fastapi_routes(
        self, codebase_path: str
    ) -> tuple[list[Endpoint], list[str]]:
        """Extract FastAPI routes from ``.py`` files.

        Scans every ``.py`` file under *codebase_path* for
        ``@router.<method>()`` / ``@app.<method>()`` decorators.
        Auth requirement is inferred when a ``Depends(get_current_user)``-style
        dependency appears in the decorated function's signature.

        Parameters
        ----------
        codebase_path:
            Absolute or relative path to the root of the codebase.

        Returns
        -------
        tuple[list[Endpoint], list[str]]
            (endpoints, warnings)
        """
        endpoints: list[Endpoint] = []
        warnings: list[str] = []
        root = Path(codebase_path)

        py_files: list[Path] = list(root.rglob("*.py"))

        for filepath in py_files:
            try:
                content = filepath.read_text(encoding="utf-8", errors="replace")
            except (FileNotFoundError, PermissionError) as exc:
                msg = f"FastAPI parser: cannot read {filepath}: {exc}"
                logger.warning(msg)
                warnings.append(msg)
                continue

            lines = content.splitlines()

            for lineno, line in enumerate(lines, start=1):
                for match in _FASTAPI_DECORATOR_RE.finditer(line):
                    method = match.group(1).upper()
                    path = match.group(3).strip()

                    # Look ahead up to 10 lines for the function signature
                    # to find Depends() auth markers
                    lookahead_end = min(len(lines), lineno + 9)
                    lookahead = "\n".join(lines[lineno - 1 : lookahead_end])

                    auth_required = bool(
                        _FASTAPI_AUTH_DEP_RE.search(lookahead)
                        or _FASTAPI_AUTH_DEP_BROAD_RE.search(lookahead)
                    )

                    endpoints.append(
                        Endpoint(
                            path=path,
                            method=method,
                            auth_required=auth_required,
                            description=f"FastAPI route in {filepath.relative_to(root)}:{lineno}",
                        )
                    )

        return endpoints, warnings

    # ------------------------------------------------------------------
    # Next.js parser
    # ------------------------------------------------------------------

    def _parse_nextjs_routes(
        self, codebase_path: str
    ) -> tuple[list[Endpoint], list[str]]:
        """Extract Next.js API routes by scanning the filesystem.

        Supports both the **Pages Router** (``pages/api/**/*``) and the
        **App Router** (``app/api/**/route.{js,ts}``).

        Path derivation
        ~~~~~~~~~~~~~~~
        - ``pages/api/users/[id].ts``          →  ``/api/users/:id``
        - ``pages/api/items/[[...slug]].js``   →  ``/api/items/:slug*``
        - ``app/api/orders/route.ts``          →  ``/api/orders``

        Method inference
        ~~~~~~~~~~~~~~~~
        - App-router files: exports like ``export async function GET`` are used.
        - Pages-router files: a default-export handler is assumed to accept
          ``ANY`` method (Next.js dispatches at runtime via ``req.method``).

        Parameters
        ----------
        codebase_path:
            Absolute or relative path to the root of the codebase.

        Returns
        -------
        tuple[list[Endpoint], list[str]]
            (endpoints, warnings)
        """
        endpoints: list[Endpoint] = []
        warnings: list[str] = []
        root = Path(codebase_path)

        # ── Pages Router ────────────────────────────────────────────────
        pages_api_root = root / "pages" / "api"
        if pages_api_root.is_dir():
            for filepath in pages_api_root.rglob("*"):
                if filepath.suffix not in {".js", ".ts", ".jsx", ".tsx"}:
                    continue
                if not filepath.is_file():
                    continue

                api_path = self._nextjs_file_to_route(filepath, pages_api_root, prefix="/api")

                # Read file to detect method exports
                try:
                    content = filepath.read_text(encoding="utf-8", errors="replace")
                except (FileNotFoundError, PermissionError) as exc:
                    msg = f"Next.js parser: cannot read {filepath}: {exc}"
                    logger.warning(msg)
                    warnings.append(msg)
                    continue

                named_methods = _NEXTJS_EXPORT_METHOD_RE.findall(content)
                has_default = bool(_NEXTJS_DEFAULT_EXPORT_RE.search(content))

                if named_methods:
                    for method in named_methods:
                        endpoints.append(
                            Endpoint(
                                path=api_path,
                                method=method.upper(),
                                auth_required=False,
                                description=f"Next.js pages-router in {filepath.relative_to(root)}",
                            )
                        )
                elif has_default:
                    endpoints.append(
                        Endpoint(
                            path=api_path,
                            method="ANY",
                            auth_required=False,
                            description=f"Next.js pages-router (default handler) in {filepath.relative_to(root)}",
                        )
                    )
                else:
                    msg = (
                        f"Next.js parser: no recognisable export in {filepath}; "
                        "could not determine HTTP method."
                    )
                    logger.warning(msg)
                    warnings.append(msg)

        # ── App Router ──────────────────────────────────────────────────
        app_api_root = root / "app" / "api"
        if app_api_root.is_dir():
            # Match route.js / route.ts (and jsx/tsx variants)
            for filepath in app_api_root.rglob("route.*"):
                if filepath.suffix not in {".js", ".ts", ".jsx", ".tsx"}:
                    continue
                if not filepath.is_file():
                    continue

                # The route path is derived from the directory, not the filename
                api_path = self._nextjs_file_to_route(
                    filepath.parent,  # type: ignore[arg-type]
                    app_api_root,
                    prefix="/api",
                    is_directory=True,
                )

                try:
                    content = filepath.read_text(encoding="utf-8", errors="replace")
                except (FileNotFoundError, PermissionError) as exc:
                    msg = f"Next.js parser: cannot read {filepath}: {exc}"
                    logger.warning(msg)
                    warnings.append(msg)
                    continue

                named_methods = _NEXTJS_EXPORT_METHOD_RE.findall(content)
                if named_methods:
                    for method in named_methods:
                        endpoints.append(
                            Endpoint(
                                path=api_path,
                                method=method.upper(),
                                auth_required=False,
                                description=f"Next.js app-router in {filepath.relative_to(root)}",
                            )
                        )
                else:
                    msg = (
                        f"Next.js parser: no exported HTTP handlers found in {filepath}."
                    )
                    logger.warning(msg)
                    warnings.append(msg)

        return endpoints, warnings

    # ------------------------------------------------------------------
    # Deduplication
    # ------------------------------------------------------------------

    def _deduplicate(self, endpoints: list[Endpoint]) -> list[Endpoint]:
        """Remove duplicate endpoints, keeping the first occurrence.

        Two endpoints are considered duplicates when both their ``path`` and
        ``method`` (case-insensitive) are identical.

        Parameters
        ----------
        endpoints:
            Flat list of endpoints, potentially containing duplicates.

        Returns
        -------
        list[Endpoint]
            Deduplicated list in original order.
        """
        seen: set[tuple[str, str]] = set()
        unique: list[Endpoint] = []

        for ep in endpoints:
            key = (ep.path.lower(), ep.method.upper())
            if key not in seen:
                seen.add(key)
                unique.append(ep)
            else:
                logger.debug(
                    "Deduplicate: dropping duplicate endpoint %s %s",
                    ep.method,
                    ep.path,
                )

        return unique

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _nextjs_file_to_route(
        filepath: Path,
        api_root: Path,
        prefix: str = "/api",
        is_directory: bool = False,
    ) -> str:
        """Convert a Next.js API file (or directory) path to a URL route string.

        Dynamic segments ``[param]`` become ``:param`` and catch-all segments
        ``[[...slug]]`` / ``[...slug]`` become ``:slug*``.

        Parameters
        ----------
        filepath:
            The ``.js``/``.ts`` file path (or directory for app-router).
        api_root:
            The ``pages/api`` or ``app/api`` root directory.
        prefix:
            Leading prefix to prepend (default ``/api``).
        is_directory:
            When ``True``, *filepath* is a directory — skip stem extraction.

        Returns
        -------
        str
            URL route string, e.g. ``/api/users/:id``.
        """
        try:
            relative = filepath.relative_to(api_root)
        except ValueError:
            return prefix

        if is_directory:
            parts = list(relative.parts)
        else:
            # Drop file extension and use stem
            parts = list(relative.parent.parts)
            stem = filepath.stem
            # Strip index files — they map to the parent route
            if stem.lower() not in {"index", "route"}:
                parts.append(stem)

        normalized_parts: list[str] = []
        for part in parts:
            # Replace [[...slug]] or [...slug] with :slug*
            part = re.sub(r"\[\[?\.\.\.([\w]+)\]\]?", r":\1*", part)
            # Replace [param] with :param
            part = re.sub(r"\[([\w]+)\]", r":\1", part)
            normalized_parts.append(part)

        if not normalized_parts:
            return prefix

        route = prefix + "/" + "/".join(normalized_parts)
        return route
