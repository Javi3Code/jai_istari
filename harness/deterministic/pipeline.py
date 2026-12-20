"""The deterministic pipeline: nine ordered phases, no skipping, no reordering."""

from __future__ import annotations

import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from .models import (
    Candidate,
    CapabilityRequest,
    PhaseResult,
    PipelineContext,
    PipelineResult,
    json_safe,
)
from .phases import PHASES, PhaseSpec

ADAPTER_NAMES: tuple[str, ...] = (
    "search",
    "verify",
    "download",
    "inspect",
    "static_scan",
    "dependency_review",
    "build_sandbox",
    "run_tests",
    "verify_outputs",
)


@dataclass
class PhaseAdapters:
    search: Callable[[PipelineContext], PhaseResult]
    verify: Callable[[PipelineContext], PhaseResult]
    download: Callable[[PipelineContext], PhaseResult]
    inspect: Callable[[PipelineContext], PhaseResult]
    static_scan: Callable[[PipelineContext], PhaseResult]
    dependency_review: Callable[[PipelineContext], PhaseResult]
    build_sandbox: Callable[[PipelineContext], PhaseResult]
    run_tests: Callable[[PipelineContext], PhaseResult]
    verify_outputs: Callable[[PipelineContext], PhaseResult]


def phase_key(spec: PhaseSpec) -> str:
    return spec.name.replace(" ", "_")


class Pipeline:
    """Runs the nine phases strictly in order against injected adapters."""

    def __init__(self, adapters: PhaseAdapters) -> None:
        self.adapters = adapters

    def run(
        self,
        candidate: Candidate,
        workdir: Path | str | None = None,
        capability_policy: object | None = None,
        capability_request: CapabilityRequest | None = None,
    ) -> PipelineResult:
        if workdir is None:
            workdir_path = Path(tempfile.mkdtemp(prefix="gandalf-workdir-"))
        else:
            workdir_path = Path(workdir)
            workdir_path.mkdir(parents=True, exist_ok=True)

        evidence: dict[str, Any] = {
            "workdir": str(workdir_path),
            "phase_conditions": [],
        }
        context = PipelineContext(
            candidate=candidate,
            workdir=workdir_path,
            evidence=evidence,
            capability_policy=capability_policy,
            capability_request=capability_request,
        )
        # S1: capability governance at the entry point. The policy stays
        # optional at the API level, but its presence or absence is durable
        # evidence; a supplied policy is evaluated deny-only and fail closed
        # before any phase runs.
        governance = self._capability_governance(
            capability_policy, capability_request
        )
        evidence["capability_governance"] = governance
        if governance["active"] and not governance["allow"]:
            return PipelineResult(
                candidate=candidate,
                phases=[],
                passed=False,
                evidence=evidence,
            )
        results: list[PhaseResult] = []

        for spec, adapter_name in zip(PHASES, ADAPTER_NAMES):
            if len(results) != spec.number - 1 or not all(
                previous.passed for previous in results
            ):
                break
            adapter = getattr(self.adapters, adapter_name)
            try:
                raw = adapter(context)
            except Exception as exc:  # adapters must fail closed, never crash the run
                raw = PhaseResult(
                    number=spec.number,
                    name=spec.name,
                    passed=False,
                    condition=spec.condition_to_advance,
                    evidence={"error": f"adapter raised {type(exc).__name__}: {exc}"},
                )
            result = self._validate(spec, raw)
            results.append(result)
            evidence[phase_key(spec)] = result.evidence
            evidence["phase_conditions"].append(
                {
                    "number": spec.number,
                    "name": spec.name,
                    "condition": spec.condition_to_advance,
                    "passed": bool(result.passed),
                }
            )
            if not result.passed:
                break

        passed = len(results) == len(PHASES) and all(item.passed for item in results)
        return PipelineResult(
            candidate=candidate,
            phases=results,
            passed=passed,
            evidence=evidence,
        )

    @staticmethod
    def _capability_governance(
        policy: object | None, request: CapabilityRequest | None
    ) -> dict:
        """Evaluate the optional capability policy at the entry point.

        Deny-only and fail closed, reusing the same deny-only helper the
        Gandalf adapter reads (``harness.gate.capability_check``). A supplied
        policy without a request, a raising policy, or any check failure
        yields ``allow=False`` with a recorded reason; the run never crashes.
        With no policy the governance record is explicitly inactive, so the
        evidence states honestly that capability governance was not active.
        """
        if policy is None:
            return {"active": False}
        if request is None:
            return {
                "active": True,
                "allow": False,
                "reasons": [
                    "capability: policy supplied without a capability "
                    "request; denying fail closed"
                ],
            }
        token = getattr(request, "approval_token", None)
        try:
            from harness.gate.capability_check import check_capability

            decision = check_capability(
                policy,
                getattr(request, "wizard", None),
                getattr(request, "tool", None),
                resource=getattr(request, "resource", None),
                approval_token=getattr(request, "approval_token", None),
            )
            allow = getattr(decision, "allow", False) is True
            reasons = [
                json_safe(reason)
                for reason in (getattr(decision, "reasons", ()) or ())
            ]
        except Exception as exc:  # noqa: BLE001 - governance never crashes the run
            allow = False
            # Never record str(exc) here: the exception text may embed the
            # rejected approval token, and evidence is serialized into the
            # durable report. Record only the exception type name plus a
            # fixed generic message.
            reasons = [
                "capability: governance check failed: "
                f"{type(exc).__name__} (message withheld)"
            ]
        if not allow and not reasons:
            reasons = ["capability: denied without reason"]
        # Defense in depth: scrub any occurrence of the approval token value
        # from the recorded reasons before they reach durable evidence.
        if isinstance(token, str) and token:
            reasons = [
                reason.replace(token, "[REDACTED]")
                if isinstance(reason, str)
                else reason
                for reason in reasons
            ]
        return {"active": True, "allow": allow, "reasons": reasons}

    @staticmethod
    def _validate(spec: PhaseSpec, raw: Any) -> PhaseResult:
        if not isinstance(raw, PhaseResult):
            return PhaseResult(
                number=spec.number,
                name=spec.name,
                passed=False,
                condition=spec.condition_to_advance,
                evidence={
                    "contract_error": (
                        f"adapter returned {type(raw).__name__}, expected PhaseResult"
                    )
                },
            )
        problems = []
        if raw.number != spec.number:
            problems.append(f"number {raw.number} != {spec.number}")
        if raw.name != spec.name:
            problems.append(f"name {raw.name!r} != {spec.name!r}")
        if raw.condition != spec.condition_to_advance:
            problems.append(
                f"condition {raw.condition!r} != {spec.condition_to_advance!r}"
            )
        evidence = dict(raw.evidence)
        if problems:
            evidence["contract_error"] = "; ".join(problems)
            return PhaseResult(
                number=spec.number,
                name=spec.name,
                passed=False,
                condition=spec.condition_to_advance,
                evidence=evidence,
            )
        return PhaseResult(
            number=spec.number,
            name=spec.name,
            passed=bool(raw.passed),
            condition=spec.condition_to_advance,
            evidence=evidence,
        )
