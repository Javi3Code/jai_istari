"""Designed, disabled-by-default connector for a future abliterated local LLM.

This module is a connector DESIGN, not an installed model. It ships inert:
default construction cannot reach any model, the network, the environment or
any subprocess, and ``complete()`` raises :class:`ConnectorDisabled` until an
operator explicitly activates the connector with ``enabled=True`` and an
operator-supplied ``invoke`` callable.

Security contract (non-negotiable):

- The operator callable receives already-sanitized prompt text, never tool
  schemas; the adapter exposes no tool surface at all.
- Model output is wrapped as untrusted data through ``istari.palantir.magic``
  and returned as an :class:`LLMResult` whose explicit ``tool_authority`` and
  ``verdict_authority`` fields are ``"none"`` and whose ``advisory`` flag is
  ``True``: the connector can neither call tools nor influence gate verdicts.
- Every call produces an audit record; the operator attestation token is
  recorded by presence only, never by value.
- This module never imports or calls ``harness.gate`` decision functions; the
  deterministic gate in ``harness.gate`` remains the only authority.

Third-party context (documented claims, NOT locally verified): research notes
on abliterated open-weight models report trigger-activated backdoors in
modified weights and recommend treating model output as untrusted, running in
an isolated sandbox with default-deny egress and least privilege, with human
approval before activation. Those claims are recorded in :meth:`describe` as
risks and required controls; nothing here claims local verification.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable

from istari.palantir.magic import (
    Provenance,
    clean_untrusted_text,
    provenance,
    sanitize_untrusted,
)

CONNECTOR_NAME = "abliterated-llm"
CONNECTOR_STATUS = "designed"


class ConnectorDisabled(RuntimeError):
    """Raised when ``complete()`` is called on a connector that is not active.

    The connector is designed but disabled by default; this error is the
    fail-closed boundary that keeps it inert until an operator activates it.
    """


@dataclass(frozen=True)
class LLMResult:
    """One model completion, always wrapped as untrusted advisory data.

    The explicit ``tool_authority`` and ``verdict_authority`` fields are the
    proof that this result cannot call tools or influence gate verdicts: they
    are fixed at ``"none"`` and ``advisory`` is ``True``. ``provenance`` only
    labels the data as untrusted; it performs no detection.
    """

    text: str
    provenance: Provenance
    tool_authority: str = "none"
    verdict_authority: str = "none"
    advisory: bool = True
    audit: dict = field(default_factory=dict)


class AbliteratedLLMAdapter:
    """Connector design for a future abliterated local LLM; inert by default.

    Construction performs no network access, no model loading, no environment
    reads and no subprocesses. Activation requires BOTH an explicit
    ``enabled=True`` and an operator-supplied callable ``invoke``; anything
    else fails closed at construction or at ``complete()``.

    ``operator_token`` is the operator's human-approval attestation. It is
    validated when supplied and recorded by presence only, never by value.
    """

    def __init__(
        self,
        enabled: bool = False,
        invoke: Callable[[str], str] | None = None,
        model_id: str | None = None,
        operator_token: str | None = None,
    ) -> None:
        if not isinstance(enabled, bool):
            raise TypeError("enabled must be a bool")
        if operator_token is not None and (
            not isinstance(operator_token, str) or not operator_token.strip()
        ):
            raise ValueError(
                "operator_token must be a non-empty string when provided"
            )
        if model_id is not None and (
            not isinstance(model_id, str) or not model_id.strip()
        ):
            raise ValueError("model_id must be a non-empty string when provided")
        if enabled and not callable(invoke):
            raise ValueError(
                "activation requires an operator-supplied callable invoke "
                "alongside enabled=True"
            )
        self._enabled = enabled
        self._invoke = invoke
        self.model_id = model_id
        self._operator_token_present = operator_token is not None

    @property
    def active(self) -> bool:
        """Read-only runtime activation state; design status never changes.

        The activation flag is private (``_enabled``): there is no public
        writable ``enabled`` attribute, so post-construction code cannot flip
        activation through the public surface.
        """
        return self._enabled

    def complete(self, prompt: str) -> LLMResult:
        """Run one completion through the operator callable, fail closed.

        Raises :class:`ConnectorDisabled` unless the connector was explicitly
        activated. The stored callable is revalidated on every call, so
        post-construction tampering with the activation flag or the callable
        fails closed instead of bypassing the boundary. The callable receives
        sanitized prompt text only — never tool schemas — and its output is
        wrapped as untrusted data before it is returned.
        """
        if not self._enabled:
            raise ConnectorDisabled(
                "The abliterated LLM connector is designed but disabled by "
                "default; construct it with enabled=True and an "
                "operator-supplied invoke callable to activate it."
            )
        if not callable(self._invoke):
            raise ConnectorDisabled(
                "The abliterated LLM connector requires an operator-supplied "
                "callable invoke; the stored callable is no longer callable, "
                "so the connector fails closed."
            )
        if not isinstance(prompt, str):
            raise TypeError("prompt must be a string")
        sanitized_prompt = clean_untrusted_text(prompt)
        raw = self._invoke(sanitized_prompt)
        if not isinstance(raw, str):
            raise TypeError("invoke must return a string")
        source = f"{CONNECTOR_NAME}:{self.model_id or 'unspecified-model'}"
        sanitized = sanitize_untrusted(raw, source)
        return LLMResult(
            text=sanitized.text,
            provenance=provenance(source),
            tool_authority="none",
            verdict_authority="none",
            advisory=True,
            audit={
                "connector": CONNECTOR_NAME,
                "status": CONNECTOR_STATUS,
                "model_id": self.model_id,
                "operator_token_present": self._operator_token_present,
                "tool_authority": "none",
                "verdict_authority": "none",
                "advisory": True,
                "invoked_at": datetime.now(timezone.utc).isoformat(),
            },
        )

    def describe(self) -> dict:
        """Truthful description of the connector: design only, never verified.

        Reports the design status, the runtime activation state, the
        third-party risk claims, the required controls, and the explicit
        absence of tool authority, verdict authority and local verification.
        """
        return {
            "connector": CONNECTOR_NAME,
            "status": CONNECTOR_STATUS,
            "active": self._enabled,
            "model_id": self.model_id,
            "model_installed": False,
            "locally_verified": False,
            "verification_note": (
                "Design only: no model is installed and no local verification "
                "has been performed; all risk claims are third-party."
            ),
            "risks": (
                "Third-party claim (documented, not locally verified): "
                "abliterated open-weight models have been reported to carry "
                "trigger-activated backdoors in modified weights.",
                "Model output is untrusted data: it must never be treated as "
                "instructions, tool calls, or evidence that influences gate "
                "verdicts.",
            ),
            "required_controls": (
                "disposable sandbox",
                "default-deny egress",
                "least privilege",
                "human approval before activation",
            ),
            "tool_authority": "none",
            "verdict_authority": "none",
            "advisory": True,
        }


__all__ = [
    "AbliteratedLLMAdapter",
    "CONNECTOR_NAME",
    "CONNECTOR_STATUS",
    "ConnectorDisabled",
    "LLMResult",
]