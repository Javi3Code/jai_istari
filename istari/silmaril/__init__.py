"""Istari silmaril connectors: designed, disabled-by-default integrations.

This package holds connector designs for future model integrations. Nothing
here installs, loads or contacts a model: every connector ships inert and
requires explicit operator activation. See ``istari.silmaril.abliterated`` for the
abliterated local LLM connector design.
"""

from istari.silmaril.abliterated import (
    CONNECTOR_NAME,
    CONNECTOR_STATUS,
    AbliteratedLLMAdapter,
    ConnectorDisabled,
    LLMResult,
)

__all__ = [
    "CONNECTOR_NAME",
    "CONNECTOR_STATUS",
    "AbliteratedLLMAdapter",
    "ConnectorDisabled",
    "LLMResult",
]