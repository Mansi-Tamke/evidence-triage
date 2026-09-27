"""Module 5: scoring and the four-configuration ablation.

Governed by docs/scoring-spec.md, which was committed before any file in this package existed
(rule PRE1). This package reads labels - it is the first module allowed to - but it changes
nothing in Modules 1-4 and tunes nothing (rule D1).
"""

# The version of docs/scoring-spec.md this code implements. `python -m scoring check`
# refuses to report ready if the document says otherwise.
SPEC_VERSION = "1.0"
