# tests/ — package test suite

## Running

```bash
PYTHONPATH=. python3 -m unittest discover -s tests -t tests -v
```

The `-t tests` form is required because `tests/` has no `__init__.py`. The harness suite
lives beside the code it tests:

```bash
python3 -m unittest discover -s harness -t . -v
```

## Layout

- One `test_istari_*.py` per wizard or capability:
  - Bombadil: `test_istari_bombadil.py`
  - Gandalf: `test_istari_regression.py` (local injection-regression suite)
  - Radagast: `test_istari_radagast_watch.py`, `test_istari_radagast_plan.py`
  - Saruman: `test_istari_saruman_sbom.py`, `test_istari_saruman_provenance.py`
  - Blue Wizards: `test_istari_blue_runner.py`, `test_istari_blue_expedition.py`
  - Shared: `test_istari_package.py` (import and facade resolution),
    `test_istari_capabilities.py` (capability policy), `test_istari_silmaril_llm.py` (connector)
- `test_semantic_consistency.py` — guard: pins the wizard status vocabulary so status
  claims cannot drift from the code.
- `test_istari_subagent_definition.py` — guard: validates the installed subagent
  definition and its trust-boundary snippet.

## Rule

Tests assert observable effects through the public interface — CLI output, exit codes,
returned records — never internal storage. A designed or inert module is tested as inert:
its tests prove it grants nothing and runs nothing.