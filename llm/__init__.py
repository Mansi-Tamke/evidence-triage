"""Module 3: LLM triage with citation-bearing structured output.

This is the first module in which a language model sees anything. It takes a
pinned evidence bundle, builds a prompt, calls a model, and parses a structured
verdict in which every claim cites an evidence id.

What it does NOT do, deliberately:

  - it does not check whether a citation is SUPPORTED. That is Module 4's
    deterministic verifier, which re-evaluates the cited item's assertions.
    Module 3 checks only that a cited id EXISTS in the bundle.
  - it does not decide the final verdict. Module 4's abstention policy may
    override the model, which is why the schema records the model's own
    decision separately from the final one.
  - it does not score anything. That is Module 5.

Its job is to make both of those possible: a parseable, citation-bearing,
reproducible record of what a named model said about a named bundle under a
named prompt.
"""

__version__ = "0.1.0"
