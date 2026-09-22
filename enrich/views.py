"""The views: exactly what each ablation configuration puts in front of a model.

Module 5 compares configurations. For that comparison to mean anything, the
inputs have to differ in one declared way and in nothing else - not in the order
the alert fields appear, not in a heading, not in a stray blank line. So there
are two views, they are built by the same code, and the difference between them
is a suffix:

    bare      the alert facts, and nothing else
    evidence  the alert facts, then the numbered evidence

`evidence` begins with the whole of `bare`, byte for byte. That is asserted in
the tests rather than assumed, because it is the property the ablation rests on:
whatever the two configurations score differently on, it is not the way the alert
was described to them.

TWO VIEWS, FOUR CONFIGURATIONS. Module 5's four configurations are not four
views. The verifier and the abstention policy change what happens to a model's
OUTPUT, not what it is shown, so three of the four configurations share the
`evidence` view and one uses `bare`. Module 2 renders; it does not decide how many
configurations there are.

WHAT A VIEW MAY CONTAIN. A view is built from an EvidenceBundle, and a bundle is
built from a SafeAlert, so `origin` and `provenance` cannot appear in one - there
is no path by which they could. That is structural, and the tests re-check it on
the rendered text anyway, because the text is the thing that actually travels.

PINNED. `python -m enrich build` writes data/evidence/views.jsonl alongside the
bundles: for every alert, both views and the SHA-256 of each. Module 3 can then
read the exact string a run used rather than re-deriving it, and a result can be
traced to the characters that produced it.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from enum import StrEnum
from pathlib import Path

from enrich import canon, paths, render
from enrich.models import BundleRecord, EvidenceBundle

SEPARATOR = "\n\n"


class ViewName(StrEnum):
    BARE = "bare"
    EVIDENCE = "evidence"


def bare(bundle: EvidenceBundle) -> str:
    """The alert as a console would show it: no derived evidence at all."""
    return render.alert_facts(bundle.alert)


def evidence(bundle: EvidenceBundle) -> str:
    """The bare view, then the numbered evidence the model may cite."""
    return bare(bundle) + SEPARATOR + render.evidence_block(bundle)


BUILDERS = {
    ViewName.BARE: bare,
    ViewName.EVIDENCE: evidence,
}


def view(name: ViewName | str, bundle: EvidenceBundle) -> str:
    key = ViewName(name)
    return BUILDERS[key](bundle)


def digest(text: str) -> str:
    """The identity of a rendered view. UTF-8, because a view is text, not JSON."""
    return canon.sha256_hex(text.encode("utf-8"))


# --------------------------------------------------------------------------- #
# The pinned file
# --------------------------------------------------------------------------- #

def record(bundle: EvidenceBundle) -> dict:
    """One line of data/evidence/views.jsonl."""
    rendered = {name.value: view(name, bundle) for name in ViewName}
    return {
        "alert_id": bundle.alert.alert_id,
        "sha256": {name: digest(text) for name, text in rendered.items()},
        "chars": {name: len(text) for name, text in rendered.items()},
        "text": rendered,
    }


def write_views(records: Sequence[BundleRecord], path: Path = paths.EVIDENCE_VIEWS) -> int:
    """Both views for every bundle, one canonical JSON object per line.

    ASCII bytes with LF endings, for the same reason bundles.jsonl is: the file
    is hashed into the manifest, and a build on Windows and a build on Linux have
    to produce the same bytes.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = "".join(canon.canonical_json(record(item.bundle)) + "\n" for item in records)
    data = payload.encode("ascii")
    path.write_bytes(data)
    return len(data)


def read_views(path: Path = paths.EVIDENCE_VIEWS) -> dict[str, dict]:
    """views.jsonl, keyed by alert_id. Used by Modules 3 and 5."""
    if not path.is_file():
        raise FileNotFoundError(f"{paths.relative(path)} is missing; run python -m enrich build")
    out: dict[str, dict] = {}
    for line in path.read_text(encoding="ascii").splitlines():
        if line.strip():
            entry = json.loads(line)
            out[entry["alert_id"]] = entry
    return out


# --------------------------------------------------------------------------- #
# CLI:  python -m enrich show <alert-id>
# --------------------------------------------------------------------------- #

def run(alert_id: str, name: str = ViewName.EVIDENCE.value) -> int:
    from enrich.assemble import read_bundles

    try:
        records = read_bundles()
    except FileNotFoundError as exc:
        print(f"FAIL  {exc}")
        return 1

    found = [item for item in records if item.alert_id == alert_id]
    if not found:
        partial = [item.alert_id for item in records if alert_id in item.alert_id]
        print(f"FAIL  no bundle for alert {alert_id!r}")
        if partial:
            print("      did you mean: " + ", ".join(partial[:5]))
        else:
            print(f"      {len(records)} bundle(s) available; "
                  f"first is {records[0].alert_id}")
        return 1

    bundle = found[0].bundle
    text = view(name, bundle)
    print(text)
    print()
    print(f"-- {name} view, {len(text)} characters, sha256 {digest(text)[:12]}")
    print(f"-- bundle {found[0].bundle_hash[:12]}, {len(bundle.items)} evidence item(s)"
          + (f", {bundle.withheld.count} withheld" if bundle.withheld else ""))
    return 0
