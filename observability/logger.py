# observability/logger.py
from __future__ import annotations

import os
import structlog

# ── Configure at import time ───────────────────────────────────────────────
_ENV = os.environ.get("ENV", "development").lower()
_IS_DEV = _ENV in ("dev", "development", "local")

_shared_processors = [
    structlog.contextvars.merge_contextvars,
    structlog.stdlib.add_log_level,
    structlog.stdlib.add_logger_name,
    structlog.processors.TimeStamper(fmt="iso"),
    structlog.processors.StackInfoRenderer(),
    structlog.processors.format_exc_info,
]

if _IS_DEV:
    _renderer = structlog.dev.ConsoleRenderer(colors=True)
else:
    _renderer = structlog.processors.JSONRenderer()

structlog.configure(
    processors=_shared_processors + [_renderer],
    wrapper_class=structlog.BoundLogger,
    context_class=dict,
    logger_factory=structlog.PrintLoggerFactory(),
    cache_logger_on_first_use=True,
)


def get_logger(name: str) -> structlog.BoundLogger:
    """Return a named bound logger."""
    return structlog.get_logger(name)


def bind_pipeline_context(cve_id: str, run_id: str) -> None:
    """Bind pipeline-level fields to every subsequent log call in this context."""
    structlog.contextvars.bind_contextvars(cve_id=cve_id, run_id=run_id)


def clear_context() -> None:
    """Clear all bound context variables."""
    structlog.contextvars.clear_contextvars()
