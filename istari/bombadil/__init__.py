"""Bombadil: the sovereign root of the domain (canon head of the Istari system).

Bombadil is the sovereign root: master of his land, untouched by
untrusted content, holding only the standing grants declared in
configuration an agent cannot write. He never issues an allow/deny
verdict — the deterministic gate stays the only allow/deny authority —
and never widens his own grants: any widening stays a human scope
decision.

Designed-inert anchor: ``istari/bombadil/domain_root.py`` — a pure,
deny-only, fail-closed grant check with no wired runtime consumer.
"""

SOVEREIGN: bool = True
TRUST_LEVEL: str = "research"
STATUS: str = "designed"
AUTHORITY: str = "none"

# Designed-inert grant-check anchor (no runtime consumer).
DOMAIN_ROOT_POLICY = "istari/bombadil/domain_root.py"

__all__ = [
    "AUTHORITY",
    "DOMAIN_ROOT_POLICY",
    "SOVEREIGN",
    "STATUS",
    "TRUST_LEVEL",
]