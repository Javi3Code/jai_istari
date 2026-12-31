"""The single declarative scanner registry for the first-priority suite (S4).

One dependency-free module declares the three scanners ONCE — name,
binary, network class and offline guarantee — so no consumer keeps its own
copy of the scanner list:

- ``harness/gate/security_gate.py`` derives ``REQUIRED_SCANNERS`` from it;
- ``harness/flows/evaluate_repo.py`` derives ``SCANNER_NAMES`` from it and
  renders the declared network class into the evidence scanner rows.

Dependency-free by design: this module imports nothing from the harness (it
is a leaf, so no consumer can create an import cycle through it) and nothing
outside the Python standard library.

Network class ``none``: every scanner in this suite runs strictly offline in
this configuration, through the flags its wrapper already passes (see each
``offline_guarantee``). The registry declares the class and the guarantee;
it never changes an invocation, a flag, a coverage semantic or an exit code.
"""

from __future__ import annotations

from dataclasses import dataclass

# The only network class this suite declares: every scanner runs strictly
# offline. A future scanner that genuinely needs network access would declare
# a different class here, and the evidence would carry the declaration.
NETWORK_CLASS_NONE = "none"


@dataclass(frozen=True)
class ScannerSpec:
    """One declared scanner: identity, binary and offline contract.

    ``name`` is the scanner's evidence identity; ``binary`` is the
    executable name its wrapper resolves on PATH; ``network_class`` is the
    declared network class (``none``: strictly offline); ``offline_guarantee``
    is the short note of how offline operation is achieved. The flags live in
    the wrapper (``harness/gate/scanners.py``) — the registry declares, it
    never invokes.
    """

    name: str
    binary: str
    network_class: str
    offline_guarantee: str


SCANNERS: tuple[ScannerSpec, ...] = (
    ScannerSpec(
        name="semgrep",
        binary="semgrep",
        network_class=NETWORK_CLASS_NONE,
        offline_guarantee=(
            "strictly offline: local ruleset only "
            "(harness/gate/rules/semgrep-local.yaml), --metrics=off and "
            "--disable-version-check; never p/ci or --config auto"
        ),
    ),
    ScannerSpec(
        name="gitleaks",
        binary="gitleaks",
        network_class=NETWORK_CLASS_NONE,
        offline_guarantee=(
            "strictly offline: --no-git over a plain directory with the "
            "vetted local ruleset (harness/gate/rules/gitleaks.toml)"
        ),
    ),
    ScannerSpec(
        name="trivy",
        binary="trivy",
        network_class=NETWORK_CLASS_NONE,
        offline_guarantee=(
            "strictly offline: --skip-db-update --offline-scan; a missing "
            "local vulnerability database is a recorded skip, never clean"
        ),
    ),
)