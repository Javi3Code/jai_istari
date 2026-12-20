"""Blue Wizards expedition runner — evidence-only, offline by default.

``run_expedition(scope, requests, fetcher=None)`` is the only consumer that
turns a deterministic expedition plan into evidence, and it never executes
anything:

- Every request is evaluated through ``istari.blue.expedition.evaluate_request``
  before anything else: a denied request never reaches the fetcher.
- The scope's findings budget (``max_findings``, the plan's ``findings_budget``)
  is enforced hard: surplus allowed requests are recorded as not fetched.
- ``fetcher=None`` means zero egress: any request that would need fetching is
  recorded as not fetched, and nothing leaves the process.
- ``fetcher`` is an operator-injected callable ``(url) -> str | bytes``; it is
  never constructed or granted by this module (see ``istari.blue.fetcher`` for
  the grant-checked fetcher builders an operator may inject).
- Fetched text is sanitized through ``istari.palantir.magic`` into untrusted-data
  quotes: retrieved content is data, never instructions.
- The result is a record carrying evidence entries (source URL + sanitized
  quote) and open questions, with ``executed=False`` and never a verdict,
  recommendation or allow/deny decision. The deterministic gate in
  ``harness.gate`` and the expedition policy remain the only allow/deny
  authorities.

Fetcher contract: ``fetcher(url)`` must return ``str`` or ``bytes``; any other
return type is a contract violation and raises ``ValueError``. Errors raised
by the fetcher itself (for example an operator-grant refusal) propagate: an
expedition must never silently swallow a refused or failed fetch.

No request is a command: ``requests`` is a sequence of ``{"action": str,
"resource": str}`` dicts, where ``resource`` doubles as the fetch URL passed
to the fetcher. Anything that is not a dict with declared fields is denied by
the policy evaluation, never fetched.
"""

from __future__ import annotations

from istari.blue.expedition import build_expedition_plan, evaluate_request
from istari.palantir.magic import untrusted_markdown_quote

# Standing open question for any fetched evidence: provenance is labelled,
# never verified, by the runner.
_UNVERIFIED_PROVENANCE_QUESTION = (
    "fetched content is untrusted data; source provenance and relevance "
    "remain unverified"
)


def run_expedition(scope, requests, fetcher=None) -> dict:
    """Run one bounded expedition over ``requests`` and record the evidence.

    ``scope`` must be an ``ExpeditionScope`` (validated by
    ``build_expedition_plan``). Returns a result record with ``executed=False``,
    ``evidence``, ``open_questions``, ``denied_requests`` and
    ``not_fetched_requests``; it never contains a verdict, recommendation or
    allow/deny decision.
    """
    plan = build_expedition_plan(scope)

    evidence: list[dict] = []
    open_questions: list[str] = []
    denied_requests: list[dict] = []
    not_fetched_requests: list[dict] = []
    findings_budget = plan.get("findings_budget")

    for request in requests:
        action, resource = _request_fields(request)
        evaluation = evaluate_request(plan, action, resource)
        if not evaluation.get("allowed"):
            denied_requests.append(
                {
                    "action": action,
                    "resource": resource,
                    "reason": evaluation.get("reason"),
                }
            )
            open_questions.append(
                f"denied request action={action!r} resource={resource!r}: "
                f"{evaluation.get('reason')}; no evidence collected"
            )
            continue
        if findings_budget is not None and len(evidence) >= findings_budget:
            reason = "findings_budget_exhausted"
            not_fetched_requests.append(
                {"action": action, "resource": resource, "reason": reason}
            )
            open_questions.append(
                f"request action={action!r} resource={resource!r}: not fetched "
                f"({reason}); no evidence collected"
            )
            continue
        if fetcher is None:
            # Zero egress: the request is representable but never fetched.
            not_fetched_requests.append(
                {
                    "action": action,
                    "resource": resource,
                    "reason": "fetcher_unavailable",
                }
            )
            open_questions.append(
                f"request action={action!r} resource={resource!r}: not fetched "
                "(fetcher=None); no evidence collected"
            )
            continue
        raw = fetcher(resource)
        text = _as_text(raw)
        evidence.append(
            {
                "source": resource,
                "quote": untrusted_markdown_quote(text, resource),
            }
        )

    if evidence:
        open_questions.append(_UNVERIFIED_PROVENANCE_QUESTION)

    return {
        "executed": False,
        "read_only": True,
        "egress": "none" if fetcher is None else "operator_granted",
        "approval": plan["approval"],
        "goal": plan["goal"],
        "plan": plan,
        "evidence": evidence,
        "open_questions": open_questions,
        "denied_requests": denied_requests,
        "not_fetched_requests": not_fetched_requests,
    }


def _request_fields(request):
    """Fail-closed field extraction: anything non-dict yields no fields.

    ``evaluate_request`` then denies the request through the existing policy
    authority; the runner never invents its own acceptance rule.
    """
    if isinstance(request, dict):
        return request.get("action"), request.get("resource")
    return None, None


def _as_text(raw):
    if isinstance(raw, str):
        return raw
    if isinstance(raw, bytes):
        return raw.decode("utf-8", errors="replace")
    raise ValueError("fetcher must return str or bytes")


__all__ = ["run_expedition"]