"""The deterministic pipeline: nine ordered phases, no skipping, no reordering."""

from __future__ import annotations

import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from .models import Candidate, PhaseResult, PipelineContext, PipelineResult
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

    def run(self, candidate: Candidate, workdir: Path | str | None = None) -> PipelineResult:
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
            candidate=candidate, workdir=workdir_path, evidence=evidence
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
