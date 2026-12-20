"""Istari: the wizard modules of the jai_istari safe-search agent.

A scalable, importable facade layer over the existing ``harness`` code:
one sovereign root (``bombadil``), one submodule per wizard
(``gandalf``, ``radagast``, ``saruman``, ``blue``) and ``istari.palantir``
as the shared magic. Every wizard facade is thin: it resolves to
the same underlying harness callables and changes no harness behavior.
"""

WIZARDS: tuple[str, ...] = ("gandalf", "radagast", "saruman", "blue")
ROOT: str = "bombadil"
PALANTIR: str = "palantir"

__all__ = ["WIZARDS", "ROOT", "PALANTIR"]