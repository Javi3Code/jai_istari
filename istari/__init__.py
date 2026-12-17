"""Istari: the wizard modules of the jai_istari safe-search agent.

A scalable, importable facade layer over the existing ``harness`` code: one
submodule per wizard (``gandalf``, ``radagast``, ``saruman``, ``blue``) plus
``istari.common`` as the shared magic. Every facade is thin: it resolves to
the same underlying harness callables and changes no harness behavior.
"""

WIZARDS: tuple[str, ...] = ("gandalf", "radagast", "saruman", "blue")
COMMON: str = "common"

__all__ = ["WIZARDS", "COMMON"]