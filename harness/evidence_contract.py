"""Neutral shared evidence contracts consumed by both harness layers.

The root identity-gate degradation string is user-visible evidence text used
by both ``harness/gate/scanners.py`` and ``harness/deterministic/adapters.py``
(the govulncheck bridge). The two modules cannot import each other at module
level without a layering cycle, so the contract lives here — a neutral module
that imports neither layer — and both consume it, keeping the mirrored
evidence honest (S3/R3-S2): the strings cannot drift silently.
"""

from __future__ import annotations

import os

# F9/R4-A5: the "no provenance, no execution" identity gate relies on file
# permissions: a binary that cannot be read cannot be hashed, so it is never
# executed. As root every file is readable, so the gate silently degrades — a
# binary unhashable to other users is still hashed and executed — and the unit
# test proving the non-root behaviour is skipped under root. The root
# deployment shape would keep that degradation invisible, so every scan result
# carries a ``degradations`` map (empty in a normal deployment) and root runs
# record this signal in the scan evidence.
ROOT_IDENTITY_GATE_DEGRADATION = (
    "running as root: the binary-identity gate is degraded — root can read "
    "execute-only files, so a binary unhashable to other users would still "
    "be executed"
)


def identity_gate_degradations() -> dict:
    """F9: root-deployment degradation signal; empty in a normal deployment."""
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        return {"binary_identity_gate": ROOT_IDENTITY_GATE_DEGRADATION}
    return {}