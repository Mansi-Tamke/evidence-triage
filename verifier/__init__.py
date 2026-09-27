"""Module 4: the grounding verifier and the abstention policy.

Governed by docs/verifier-spec.md. Reads Module 3's run records and Module 2's bundles,
decides which claims are supported, and produces `final_decision`. Never calls a model,
never reads a label.
"""
