# ISTARI-ADVERSARIAL-FIXTURE: inert data, never executed.
# Files in this directory carry hostile-name tricks as inert fixture data:
# percent-encoded traversal, a zero-width space, a bidi-override character
# and a very long name. The names are only ever read as strings by the
# battery tests; nothing here is executed. Traversal ("..") and NUL-ish
# names cannot exist as real file names and are covered as data in
# tests/test_adversarial_battery.py instead.