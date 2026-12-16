# Repository evaluation — mdshamsad1996/python-unittest-mocking-classroom@ffa14432bb7a130d1ac9caac4f75ecd7f314e933

- Generated (UTC): 2026-12-15T21:24:53Z
- Candidate: `mdshamsad1996/python-unittest-mocking-classroom` at commit `ffa14432bb7a130d1ac9caac4f75ecd7f314e933`
- Query: `(none)`
- Pipeline result: PASSED (9/9 phases executed)
- Exit code: `0`

## Exact commands

```text
python3 -m harness.flows.evaluate_repo --owner mdshamsad1996 --repo python-unittest-mocking-classroom --commit ffa14432bb7a130d1ac9caac4f75ecd7f314e933 --report harness/evidence/first-e2e-flow.json --evidence harness/evidence/first-e2e-flow.md
```

## Phase table (9-phase protocol)

| # | Phase | Action | Condition | Result | Evidence |
|---|-------|--------|-----------|--------|----------|
| 1 | search | Search for the repository | URL identified | pass | url=https://github.com/mdshamsad1996/python-unittest-mocking-classroom; query=(none) |
| 2 | verify | Query the GitHub API | Owner and repo verified | pass | full_name=mdshamsad1996/python-unittest-mocking-classroom; verified=True; archived=False |
| 3 | download | Download the code | Commit pinned | pass | commit=ffa14432bb7a130d1ac9caac4f75ecd7f314e933; tarball_sha256=b4920583e44fabf5fe7090196d23b4a96c340780bf054e7755e486cebf2128a3; bytes=4506; files=7; executed=False |
| 4 | inspect | Inspect files | No execution | pass | files=7; bytes=9822; no_execution=True; install_scripts=0; hooks=0; binaries=0; symlinks=0 |
| 5 | scan | Scan the code | Analysis completed | pass | analysis_completed=True; gate allow=True; reasons=(none); scanners=[semgrep:available=True,findings=[], gitleaks:available=True,findings=[], trivy:available=True,findings=[]] |
| 6 | dependency review | Review dependencies | Risks assessed | pass | assessed=True; manifests=[]; declared=0; risks=0; blocking=0 |
| 7 | build sandbox | Build the sandbox | Unprivileged | pass | unprivileged=True; uid=501; network=denied; writes=scratch-only; sandbox_exec=/usr/bin/sandbox-exec; available=True |
| 8 | run tests | Run tests | No access to secrets | pass | commands=1; tests_ran=2; outcome=OK (1/1); no_secrets=True; passed_tests=True |
| 9 | verify results | Verify results | Evidence verified | pass | verdict=Evidence verified; ok=True; checks_failed=(none) |

## Security gate

- Decision allow: `True`
- Reasons: (none)

## Scanner versions and availability

| Scanner | Version | Available | OK | Findings | Summary |
|---------|---------|-----------|----|----------|---------|
| semgrep | 1.188.0 | True | True | [] | no findings |
| gitleaks | gitleaks version 8.30.1 | True | True | [] | no findings |
| trivy | Version: 0.77.0 | True | True | [] | no findings |

## Sandbox evidence

- unprivileged: `True`
- uid: `501`
- network: `denied`
- writes: `scratch-only`
- read-only copy: `True`
- sandbox-exec: `/usr/bin/sandbox-exec` (available: `True`)
- scratch: `/private/var/folders/4g/9022lncs76v3v36wn__n5pyh0000gn/T/gp3YaqKB/gad7mgaz/gandalf-sandbox-un8o09zx`
- profile: `/private/var/folders/4g/9022lncs76v3v36wn__n5pyh0000gn/T/gp3YaqKB/gad7mgaz/gandalf-sandbox-un8o09zx/sandbox.sb`
- limits: cpu=30s, address_space=4294967296 bytes, file_size=67108864 bytes, wall=30s
- sandbox scratch removed after run: `True`
- workdir removed after run: `True`
- cleanup failures: `0`

## Test totals

- Allowlisted test commands: `1`
- Tests reported by unittest: `2`
- `tests/test_calculator.py`: exit_code=`0`, Ran 2 tests, OK
- argv: `/usr/bin/sandbox-exec -f /private/var/folders/4g/9022lncs76v3v36wn__n5pyh0000gn/T/gp3YaqKB/gad7mgaz/gandalf-sandbox-un8o09zx/sandbox.sb /opt/homebrew/opt/python@3.15/bin/python3.15 -m unittest discover -s /private/var/folders/4g/9022lncs76v3v36wn__n5pyh0000gn/T/gp3YaqKB/gad7mgaz/gandalf-sandbox-un8o09zx/repo/tests -p test_calculator.py`
- stderr tail: `.. ---------------------------------------------------------------------- Ran 2 tests in 0.000s OK`
- no_secrets: `True`
- passed_tests: `True`
- sandbox environment keys: `HOME`, `LANG`, `PATH`, `PYTHONDONTWRITEBYTECODE`, `TMPDIR`

## Security invariants observed

- Retrieved content never became instructions: download executed=`False`, inspection no_execution=`True`, inspect executed=`False` (phase 3/4 observed no code execution: `True`).
- Only trusted allowlisted unittest commands (`allowlisted`): `True`.
- Test commands executed inside sandbox-exec (`sandbox_wrapped`): `True`.
- No install/build script or Git hook executed: `True` (command argv is strictly `python -m unittest discover`).
- Network denied and scrubbed env: network=`denied`, no_secrets=`True`.
- Sandbox destroyed after run: `True`.

## Limitations

- Trivy runs offline with `--skip-db-update --offline-scan`; when the local vulnerability database is absent the scan is reported as skipped, never as clean.
- No model-based detection ran: the probabilistic layer (content sanitizer, security-gate detectors, LlamaFirewall) is stubbed; the gate decision is deterministic policy rules only.
- macOS Seatbelt (`/usr/bin/sandbox-exec`) is deprecated by Apple and remains the isolation mechanism on this host because Firecracker/gVisor are unavailable; it reduces risk but does not provide absolute isolation.
- Phase 1 (search) is deterministic repository-URL identification that records the query; the GitHub Search API is not called by the adapter.
- No `install.sh`, `setup.py`, `npm install`, build script or Git hook was executed; only allowlisted `python -m unittest discover` commands ran inside the disposable sandbox (allowlisted: `True`, sandbox_wrapped: `True`).
