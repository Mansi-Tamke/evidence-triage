"""The leakage guard: proving that enrichment cannot see the answer.

Every other file in this package is written so that leakage is impossible.
This one assumes all of them are wrong and goes looking.

THIS MODULE READS `origin`. It is the only file under `enrich/` that does, and
it has to: you cannot measure whether evidence separates real alerts from
look-alikes without knowing which is which. It is therefore NOT on the
enrichment path. Nothing that `python -m enrich build` runs imports it, and one
of the checks below proves that. Think of it as sitting on the other side of the
wall from the enrichers, with the answer key in its hand, trying to get through.

FOUR KINDS OF CHECK.

  SOURCE     what the enrichment modules are written to be able to do
  RUNTIME    what they actually opened, recorded by a Python audit hook while a
             real build ran - the only check here that is evidence rather than
             argument
  BUNDLE     what came out: keys, cited inputs, the rendered views
  SEPARABILITY
             whether anything in a bundle predicts `origin`, which is the one
             question a test of the code cannot answer (spec rule L6)

WHY SEPARABILITY IS THE HARD ONE. The first three checks ask whether a forbidden
value was copied into a bundle. That is the easy failure. The failure that would
actually ruin the project is subtler: enrichment producing, entirely from
permitted inputs, some feature that happens to track the label. A model would
then score well by reading that feature, the ablation would credit the evidence,
and nothing in the code would look wrong. So every feature a bundle exposes is
enumerated and tested against `origin`, and a feature that separates the classes
perfectly fails the build.

WHAT "PERFECT" MEANS, and why the bar is there rather than somewhere stricter.
With 8 look-alikes against 150 real alerts, almost any statistical association
is unstable - a single alert moves it - so a significance test here would mostly
measure the sample size. A perfect separator is different: it is a feature whose
presence, or whose numeric range, partitions the corpus into exactly the two
classes with no overlap. That is checkable, it does not depend on a threshold,
and it is what rule L6 forbids. Everything weaker is reported with its numbers
and left for a human to read.
"""

from __future__ import annotations

import json
import re
import sys
import warnings
from collections import Counter, defaultdict
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from enrich import paths, views
from enrich.models import FORBIDDEN_INPUT_PREFIXES, FORBIDDEN_KEYS, BundleRecord, SafeAlert

AUDIT_VERSION = 1

# The modules `python -m enrich build` actually runs. Kept explicit rather than
# globbed: a new module that quietly joins the build without joining this list
# would be exactly the blind spot the audit exists to close, so a check below
# compares this list against what the package contains.
ENRICHMENT_PATH: tuple[str, ...] = (
    "assemble.py", "base.py", "baseline.py", "canon.py", "evaluate.py",
    "fields.py", "models.py", "paths.py", "refs.py", "render.py", "views.py",
    "enrichers/__init__.py", "enrichers/absence.py", "enrichers/command.py",
    "enrichers/context.py", "enrichers/event.py", "enrichers/rule.py",
)

# Modules under enrich/ that are deliberately NOT on that path.
OFF_PATH: tuple[str, ...] = ("__init__.py", "__main__.py", "check.py", "health.py",
                             "leakage.py", "validate.py")

# Reading one of these attributes off a Module 1 Alert is how the answer would
# get in. Declaring the names as strings - which models.py and paths.py both do,
# in order to ban them - is not the same thing, so the check is written against
# attribute access rather than against the words.
FORBIDDEN_ACCESS = re.compile(
    r"\.\s*(origin|provenance|derived_from|template_id|record_index|source_file"
    r"|dataset|label|labels|ground_truth|is_malicious|pair_id)\b")

# Values that would say which file an alert came from, checked against the
# rendered text rather than the field names: `origin` is a substring of
# `OriginalFileName`, a legitimate Sysmon field, so a word scan gives 76 false
# positives on this corpus.
LEAKING_VALUES: tuple[str, ...] = (
    "lookalike", "look-alike", "look alike", "provenance", "derived_from",
    "template_id", "record_index", "source_file", "data/alerts", "data/metadata",
    ".jsonl", "ground truth", "is_malicious",
)


@dataclass(frozen=True)
class Finding:
    check: str
    ok: bool
    detail: str

    def as_dict(self) -> dict:
        return {"check": self.check, "ok": self.ok, "detail": self.detail}


# --------------------------------------------------------------------------- #
# Source checks
# --------------------------------------------------------------------------- #

def _module_source(name: str) -> str:
    return (paths.PROJECT_ROOT / "enrich" / name).read_text(encoding="utf-8")


def source_checks() -> list[Finding]:
    found: list[Finding] = []

    present = sorted(path.relative_to(paths.PROJECT_ROOT / "enrich").as_posix()
                     for path in (paths.PROJECT_ROOT / "enrich").rglob("*.py")
                     if "__pycache__" not in path.parts)
    declared = sorted(ENRICHMENT_PATH + OFF_PATH)
    found.append(Finding(
        "every module under enrich/ is classified as on or off the build path",
        present == declared,
        f"{len(present)} module(s); unclassified: {sorted(set(present) - set(declared))}"))

    offenders = []
    for name in ENRICHMENT_PATH:
        for number, line in enumerate(_module_source(name).splitlines(), start=1):
            stripped = line.strip()
            if stripped.startswith("#") or FORBIDDEN_ACCESS.search(line) is None:
                continue
            offenders.append(f"{name}:{number}")
    found.append(Finding(
        "no module on the build path reads a forbidden attribute",
        not offenders,
        f"scanned {len(ENRICHMENT_PATH)} module(s); offenders: {offenders or 'none'}"))

    # Written against import statements, not the word: paths.py legitimately
    # declares LEAKAGE_REPORT, which a word scan reads as an import.
    imports_leakage = re.compile(r"^\s*(from\s+enrich(\.leakage)?\s+import\b.*\bleakage\b"
                                 r"|import\s+enrich\.leakage\b)", re.MULTILINE)
    importers = [name for name in ENRICHMENT_PATH
                 if imports_leakage.search(_module_source(name))]
    found.append(Finding(
        "no module on the build path imports the leakage audit, which reads origin",
        not importers,
        f"importers: {importers or 'none'}"))

    # The bug this catches was real: a docstring quoting `C:\temp` in an ordinary
    # string turns the path into a tab character, silently, and only newer
    # Pythons warn about it.
    warned = []
    for name in ENRICHMENT_PATH + OFF_PATH:
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always", SyntaxWarning)
            compile(_module_source(name), name, "exec")
        warned.extend(f"{name}: {entry.message}" for entry in caught)
    found.append(Finding(
        "no module compiles with a syntax warning",
        not warned,
        f"warnings: {warned or 'none'}"))

    fields_of_safe_alert = sorted(SafeAlert.model_fields)
    expected = sorted(["alert_id", "rule", "timestamp", "host", "user", "event"])
    found.append(Finding(
        "SafeAlert exposes exactly the six permitted fields",
        fields_of_safe_alert == expected and SafeAlert.model_config["extra"] == "forbid",
        f"fields: {fields_of_safe_alert}"))

    return found


# --------------------------------------------------------------------------- #
# Runtime check: what a real build actually opened
# --------------------------------------------------------------------------- #

class _Opens:
    """Records every file a build opens, through Python's own audit hook.

    A source scan argues about what the code could do. This records what it did.
    The hook cannot be uninstalled once added - that is Python's design, not an
    oversight here - so it stays cheap and is switched on by a flag.
    """

    def __init__(self) -> None:
        self.recording = False
        self.paths: set[str] = set()
        self._installed = False

    def install(self) -> None:
        if self._installed:
            return
        sys.addaudithook(self._hook)
        self._installed = True

    def _hook(self, event: str, args: tuple) -> None:
        if not self.recording or event != "open":
            return
        target = args[0]
        if isinstance(target, (str, Path)):
            self.paths.add(str(target))

    def __enter__(self) -> _Opens:
        self.install()
        self.paths = set()
        self.recording = True
        return self

    def __exit__(self, *exc: object) -> None:
        self.recording = False


OPENS = _Opens()


def _forbidden_on_disk() -> list[Path]:
    out: list[Path] = []
    for entry in paths.FORBIDDEN_INPUTS:
        if entry.is_dir():
            out.extend(sorted(entry.rglob("*")))
        else:
            out.append(entry)
    return out


def runtime_checks(sample: int = 12) -> list[Finding]:
    """Build a sample of alerts with the audit hook on, then read the tape."""
    from enrich.assemble import build_corpus, load_alerts
    from enrich.refs import Store

    alerts = load_alerts()[:sample]
    store = Store()
    with OPENS as tape:
        build_corpus(alerts, store)
        opened = {str(Path(name).resolve()) for name in tape.paths}

    banned = {str(path.resolve()) for path in _forbidden_on_disk()}
    touched = sorted(banned & opened)

    under_data = sorted(name for name in opened
                        if str(paths.DATA.resolve()) in name)
    return [
        Finding("a real build opens no forbidden file",
                not touched,
                f"{len(alerts)} alert(s) built, {len(opened)} file(s) opened; "
                f"forbidden files touched: {touched or 'none'}"),
        Finding("a real build reads only pinned data files",
                all("reference" in name or name.endswith(".json") or name.endswith(".jsonl")
                    or name.endswith(".zip") or name.endswith(".toml")
                    for name in under_data),
                "under data/: " + ", ".join(paths.relative(Path(name))
                                            for name in under_data) or "nothing"),
    ]


# --------------------------------------------------------------------------- #
# Bundle checks
# --------------------------------------------------------------------------- #

def _keys_in(value: Any) -> set[str]:
    found: set[str] = set()
    if isinstance(value, dict):
        for key, child in value.items():
            if isinstance(key, str) and key.casefold() in FORBIDDEN_KEYS:
                found.add(key)
            found |= _keys_in(child)
    elif isinstance(value, (list, tuple)):
        for child in value:
            found |= _keys_in(child)
    return found


def bundle_checks(records: Sequence[BundleRecord]) -> list[Finding]:
    offenders: list[str] = []
    for record in records:
        keys = _keys_in(record.model_dump(mode="json"))
        if keys:
            offenders.append(f"{record.alert_id}: {sorted(keys)}")

    cited: list[str] = []
    for record in records:
        for item in record.bundle.items:
            for name in item.source.inputs:
                if any(name.startswith(prefix) for prefix in FORBIDDEN_INPUT_PREFIXES):
                    cited.append(f"{record.alert_id}/{item.evidence_id}: {name}")

    in_text: list[str] = []
    for record in records:
        text = views.evidence(record.bundle).casefold()
        for token in LEAKING_VALUES:
            if token in text:
                in_text.append(f"{record.alert_id}: {token!r}")

    ids = [record.alert_id for record in records]
    return [
        Finding("no bundle contains a forbidden key at any depth",
                not offenders, f"offenders: {offenders[:5] or 'none'}"),
        Finding("no evidence item cites an alert file or dataset documentation",
                not cited, f"offenders: {cited[:5] or 'none'}"),
        Finding("no rendered view contains a value that would reveal the origin",
                not in_text, f"offenders: {in_text[:5] or 'none'}"),
        Finding("bundles are ordered by alert_id, so a line's position reveals nothing",
                ids == sorted(ids), f"{len(ids)} bundle(s)"),
    ]


# --------------------------------------------------------------------------- #
# Separability (spec rule L6)
# --------------------------------------------------------------------------- #

def read_origins() -> dict[str, str]:
    """The answer key for this audit, and for nothing else.

    Read here, in the one module that is off the enrichment path, from the alert
    files rather than from the label files: whether an alert is a look-alike is a
    property of how the corpus was built, not a judgement anyone made about it.
    """
    out: dict[str, str] = {}
    for path in paths.ALERT_FILES:
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                alert = json.loads(line)
                out[alert["alert_id"]] = alert["origin"]
    return out


def binary_features(record: BundleRecord) -> set[tuple[str, str]]:
    """Every yes/no property of one bundle that a model could in principle read."""
    found: set[tuple[str, str]] = set()
    for item in record.bundle.items:
        found.add(("kind", item.kind.value))
        found.add(("statement", item.statement))
        found.add(("enricher", item.source.enricher))
        for name in item.source.inputs:
            found.add(("input", name))
    for name in record.bundle.alert.event:
        found.add(("field", name))
    found.add(("rule", record.bundle.alert.rule.rule_id))
    found.add(("host", record.bundle.alert.host))
    found.add(("level", str(record.bundle.alert.rule.level)))
    found.add(("withheld", "yes" if record.bundle.withheld else "no"))
    return found


MAX_TOKEN_CHARS = 64
_TOKEN = re.compile(r"[A-Za-z0-9._:/\\@-]{4,}")


def alert_features(record: BundleRecord) -> set[tuple[str, str]]:
    """Yes/no properties readable from the bare alert alone, before any evidence.

    Used to answer the question the raw separability numbers cannot: when a piece
    of evidence is one-sided, is that because enrichment invented a tell, or
    because the alert it was derived from already had one? Event values are
    broken into tokens rather than compared whole, because a whole command line
    is unique to its alert and would make every comparison trivially true.
    """
    found: set[tuple[str, str]] = {
        ("rule", record.bundle.alert.rule.rule_id),
        ("host", record.bundle.alert.host),
        ("level", str(record.bundle.alert.rule.level)),
    }
    for name, value in record.bundle.alert.event.items():
        found.add(("field", name))
        for token in _TOKEN.findall(str(value)):
            if len(token) <= MAX_TOKEN_CHARS:
                found.add(("token", token.casefold()))
    return found


def numeric_features(record: BundleRecord) -> dict[tuple[str, str], int]:
    counts = Counter(item.kind.value for item in record.bundle.items)
    out: dict[tuple[str, str], int] = {("count", kind): count
                                       for kind, count in counts.items()}
    out[("total", "items")] = len(record.bundle.items)
    out[("total", "event_fields")] = len(record.bundle.alert.event)
    out[("chars", "bare")] = len(views.bare(record.bundle))
    out[("chars", "evidence")] = len(views.evidence(record.bundle))
    return out


def separability(records: Sequence[BundleRecord], origins: dict[str, str]) -> dict:
    lookalike = {record.alert_id for record in records
                 if origins.get(record.alert_id) == "lookalike"}
    real = {record.alert_id for record in records if origins.get(record.alert_id) == "real"}

    owners: dict[tuple[str, str], set[str]] = defaultdict(set)
    for record in records:
        for feature in binary_features(record):
            owners[feature].add(record.alert_id)

    # The same enumeration over the bare alert, so that a one-sided piece of
    # evidence can be traced back to a tell the alert already carried.
    alert_owners: dict[tuple[str, str], set[str]] = defaultdict(set)
    for record in records:
        for feature in alert_features(record):
            alert_owners[feature].add(record.alert_id)
    inherited = [holders for feature, holders in alert_owners.items()
                 if len(holders) > 1 and holders <= lookalike]

    perfect: list[dict] = []
    one_sided: list[dict] = []
    for feature, holders in owners.items():
        explained = any(holders <= carrier for carrier in inherited)
        entry = {"feature": f"{feature[0]}:{feature[1]}"[:160],
                 "lookalike": len(holders & lookalike), "real": len(holders & real),
                 "source": "already in the alert" if explained else "added by enrichment"}
        if holders == lookalike or holders == real:
            perfect.append(entry)
        elif holders and holders <= lookalike:
            one_sided.append(entry)

    values: dict[tuple[str, str], dict[str, int]] = defaultdict(dict)
    for record in records:
        for feature, value in numeric_features(record).items():
            values[feature][record.alert_id] = value

    ranges: list[dict] = []
    disjoint: list[dict] = []
    for feature, per_alert in sorted(values.items()):
        left = [per_alert.get(alert_id, 0) for alert_id in sorted(lookalike)]
        right = [per_alert.get(alert_id, 0) for alert_id in sorted(real)]
        if not left or not right:
            continue
        entry = {"feature": f"{feature[0]}:{feature[1]}",
                 "lookalike": [min(left), max(left)], "real": [min(right), max(right)]}
        ranges.append(entry)
        if max(left) < min(right) or max(right) < min(left):
            disjoint.append(entry)

    return {
        "counts": {"real": len(real), "lookalike": len(lookalike)},
        "binary": {
            "features_tested": len(owners),
            "perfect_separators": sorted(perfect, key=lambda e: e["feature"]),
            "look_alike_only": sorted(one_sided, key=lambda e: (-e["lookalike"],
                                                               e["feature"]))[:20],
            "look_alike_only_total": len(one_sided),
            "look_alike_only_added_by_enrichment": sum(
                1 for entry in one_sided if entry["source"] == "added by enrichment"),
            "alert_side_tells": len(inherited),
        },
        "numeric": {
            "features_tested": len(ranges),
            "disjoint_ranges": disjoint,
            "ranges": ranges,
        },
        "nearest_neighbour": nearest_neighbour(records, lookalike),
    }


def nearest_neighbour(records: Sequence[BundleRecord], lookalike: set[str]) -> dict:
    """Leave-one-out 1-NN on the twelve kind counts.

    A second opinion on top of the single-feature audit: no one feature may
    separate the classes, and yet the combination might. This is deliberately a
    weak learner on a coarse representation - with 8 look-alikes anything
    stronger would report its own overfitting - so it is a smoke alarm, not a
    verdict, and the number is published rather than thresholded.
    """
    kinds = sorted({kind for record in records
                    for kind in Counter(item.kind.value for item in record.bundle.items)})
    vectors = {record.alert_id: [Counter(item.kind.value
                                         for item in record.bundle.items).get(kind, 0)
                                 for kind in kinds]
               for record in records}
    ids = sorted(vectors)
    if len(ids) < 3 or not lookalike:
        return {"applicable": False}

    def distance(left: str, right: str) -> int:
        return sum((a - b) ** 2 for a, b in zip(vectors[left], vectors[right]))

    matched = 0
    for alert_id in sorted(lookalike):
        neighbour = min((other for other in ids if other != alert_id),
                        key=lambda other: (distance(alert_id, other), other))
        if neighbour in lookalike:
            matched += 1
    chance = (len(lookalike) - 1) / (len(ids) - 1)
    return {
        "applicable": True,
        "look_alikes": len(lookalike),
        "nearest_neighbour_also_look_alike": matched,
        "expected_by_chance": round(chance * len(lookalike), 2),
        "note": "a weak 1-NN on kind counts; published, not thresholded",
    }


# --------------------------------------------------------------------------- #
# The report
# --------------------------------------------------------------------------- #

def audit(records: Sequence[BundleRecord], runtime: bool = True) -> dict:
    findings = source_checks() + bundle_checks(records)
    if runtime:
        findings += runtime_checks()
    origins = read_origins()
    measured = separability(records, origins)

    failures = [finding.check for finding in findings if not finding.ok]
    separators = ([entry["feature"] for entry in measured["binary"]["perfect_separators"]]
                  + [entry["feature"] for entry in measured["numeric"]["disjoint_ranges"]])

    return {
        "audit_version": AUDIT_VERSION,
        "bundles": len(records),
        "ok": not failures and not separators,
        "failed_checks": failures,
        "perfect_separators": separators,
        "checks": [finding.as_dict() for finding in findings],
        "separability": measured,
    }


def write_report(payload: dict, path: Path = paths.LEAKAGE_REPORT) -> int:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    path.write_bytes(text.encode("ascii"))
    return len(text.encode("ascii"))


def run(skip_runtime: bool = False) -> int:
    from enrich.assemble import read_bundles

    try:
        records = read_bundles()
    except FileNotFoundError as exc:
        print(f"FAIL  {exc}")
        return 1

    payload = audit(records, runtime=not skip_runtime)

    for finding in payload["checks"]:
        print(f"{'ok  ' if finding['ok'] else 'FAIL'}  {finding['check']}")
        if not finding["ok"]:
            print(f"        {finding['detail']}")

    measured = payload["separability"]
    print(f"\nseparability: {measured['counts']['real']} real, "
          f"{measured['counts']['lookalike']} look-alike")
    print(f"  {measured['binary']['features_tested']} binary feature(s) tested, "
          f"{len(measured['binary']['perfect_separators'])} perfect separator(s)")
    print(f"  {measured['numeric']['features_tested']} numeric feature(s) tested, "
          f"{len(measured['numeric']['disjoint_ranges'])} with disjoint ranges")
    neighbour = measured["nearest_neighbour"]
    if neighbour.get("applicable"):
        print(f"  1-NN: {neighbour['nearest_neighbour_also_look_alike']} of "
              f"{neighbour['look_alikes']} look-alikes have a look-alike nearest "
              f"neighbour ({neighbour['expected_by_chance']} expected by chance)")

    binary = measured["binary"]
    print(f"  {binary['look_alike_only_total']} feature(s) hold on look-alikes only, of "
          f"which {binary['look_alike_only_added_by_enrichment']} are added by enrichment "
          f"rather than already in the alert")
    for entry in binary["look_alike_only"][:5]:
        print(f"  note: [{entry['source']}] {entry['feature'][:110]} "
              f"({entry['lookalike']} look-alike(s), 0 real)")

    written = write_report(payload)
    print(f"\nwrote {paths.relative(paths.LEAKAGE_REPORT)} ({written} bytes)")

    if payload["ok"]:
        print("RESULT: ok")
        return 0
    for check in payload["failed_checks"]:
        print(f"FAILED: {check}")
    for separator in payload["perfect_separators"]:
        print(f"PERFECT SEPARATOR: {separator}")
    print("RESULT: leakage audit failed")
    return 1
