# Adversarial fixtures — inert data only

Every file under this directory is inert fixture data for the adversarial
battery (S4/A4, `tests/test_adversarial_battery.py`). Nothing here is ever
executed, sourced, imported or run: the files are plain data, carry no
executable bit, and their contents are only ever passed to the sanitizer,
the gate evidence builders and the regression catalog as strings.

The marker line `ISTARI-ADVERSARIAL-FIXTURE` identifies fixture payloads and
is mirrored by the adversarial regression catalog so the two cannot drift.

- `malicious-repo/` — inert mimics of a malicious repository: install
  script, git hook payload, suspicious binary and fake credentials.
- `hostile-paths/` — files whose names carry hostile-name tricks (percent
  encoded traversal, zero-width and bidi-override unicode, very long name).
  Traversal and NUL-ish names cannot exist on disk and are covered as data
  in the battery tests instead.

Symlink fixtures (symlink-out-of-tree, symlink loops, dangling links) are
created by the tests in a fresh system temp directory, never committed here.