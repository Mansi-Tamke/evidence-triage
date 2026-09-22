"""What the evidence layer actually covers, alert by alert.

The gate in step 2.14 asks whether the bundles are *correct*. This asks whether
they are *enough*, which is a different question and the one Module 3 will run
into first.

THE NUMBER THIS EXISTS FOR. Every alert gets rule-derived evidence - what the
detection was looking for, how its author graded it, which ATT&CK technique it
claims - because that comes from the rule and the rule always exists. None of it
says anything about *this* alert. The evidence that discriminates is the evidence
derived from the event: what ran, what started it, what it was told to do, whose
account it ran under, where the file lives, what it talked to. So the headline
coverage measure is the count of event-derived items per alert, and the alerts at
the bottom of that distribution are the ones where a model has the rule and
almost nothing else.

Those alerts are not a defect to be fixed by writing more enrichers. In this
corpus they are PowerShell EventID 4103 records that carry eight fields, no
image, and no command line: there is nothing further to derive. That is exactly
what K12 absence evidence says on them, in so many words. Module 3 should be
abstaining there, Module 5 should be reporting coverage separately from
precision, and this report is where the count comes from - measured before any
model has seen a bundle, so the number cannot later be chosen to suit a result.

This module is off the enrichment path. It reads the alert files to re-run the
field policy and account for every field name, and it never reads `origin`.
"""

from __future__ import annotations

import json
import statistics
from collections import Counter, defaultdict
from collections.abc import Sequence
from pathlib import Path

from enrich import fields, paths, views
from enrich.assemble import MAX_CHARS, MAX_ITEMS, load_alerts, read_bundles, rendered_evidence
from enrich.enrichers import all_enrichers
from enrich.models import BundleRecord, EvidenceKind

REPORT_VERSION = 1

# The kinds that say something about THIS alert rather than about the rule that
# fired, the corpus it sits in, or what is missing. Declared here, and used as
# the coverage measure, so "how much evidence does this alert have" cannot
# quietly come to mean "how many sentences did we manage to produce".
EVENT_DERIVED: frozenset[str] = frozenset({
    EvidenceKind.PROCESS_IDENTITY.value,
    EvidenceKind.PROCESS_LINEAGE.value,
    EvidenceKind.COMMAND_LINE.value,
    EvidenceKind.FILE_PATH.value,
    EvidenceKind.NETWORK_INDICATOR.value,
    EvidenceKind.ACCOUNT_CONTEXT.value,
})

# An alert at or below this many event-derived items is reported as thin. One
# item is almost always the account the record was written under, which on a
# Sysmon record is the logging service and not the actor (see K9).
THIN_AT_OR_BELOW = 1


def _spread(values: Sequence[int]) -> dict:
    ordered = sorted(values)
    if not ordered:
        return {}
    return {
        "min": ordered[0],
        "p10": ordered[max(0, len(ordered) // 10 - 1)],
        "median": float(statistics.median(ordered)),
        "mean": round(statistics.mean(ordered), 2),
        "p90": ordered[min(len(ordered) - 1, (len(ordered) * 9) // 10)],
        "max": ordered[-1],
    }


# --------------------------------------------------------------------------- #
# Coverage
# --------------------------------------------------------------------------- #

def event_derived(record: BundleRecord) -> int:
    return sum(1 for item in record.bundle.items if item.kind.value in EVENT_DERIVED)


def coverage(records: Sequence[BundleRecord]) -> dict:
    kind_order = [kind.value for kind in EvidenceKind]
    carrying = Counter()
    for record in records:
        for kind in {item.kind.value for item in record.bundle.items}:
            carrying[kind] += 1

    discriminating = {record.alert_id: event_derived(record) for record in records}
    thin = sorted(alert_id for alert_id, count in discriminating.items()
                  if count <= THIN_AT_OR_BELOW)
    by_rule = Counter(record.bundle.alert.rule.title for record in records
                      if record.alert_id in set(thin))

    return {
        "items_per_alert": _spread([len(record.bundle.items) for record in records]),
        "kinds_per_alert": _spread([len({item.kind.value for item in record.bundle.items})
                                    for record in records]),
        "alerts_carrying_each_kind": {kind: carrying[kind] for kind in kind_order},
        "event_derived_items": {
            "kinds": sorted(EVENT_DERIVED),
            **_spread(list(discriminating.values())),
            "histogram": {str(count): total for count, total
                          in sorted(Counter(discriminating.values()).items())},
        },
        "thin": {
            "criterion": f"at most {THIN_AT_OR_BELOW} event-derived evidence item(s)",
            "count": len(thin),
            "share": round(len(thin) / len(records), 4) if records else 0.0,
            "alerts": thin,
            "by_rule": dict(by_rule.most_common()),
            "note": "not a defect to fix with more enrichers: these events carry no image and "
                    "no command line, which is what their K12 absence evidence states",
        },
    }


# --------------------------------------------------------------------------- #
# The field policy, accounted for across the whole corpus
# --------------------------------------------------------------------------- #

def field_policy() -> dict:
    kept: Counter = Counter()
    dropped: Counter = Counter()
    unknown: Counter = Counter()
    placeholders: Counter = Counter()
    truncated_upstream: Counter = Counter()
    truncated_here: Counter = Counter()

    alerts = load_alerts()
    for alert in alerts:
        _, report = fields.apply(dict(alert.event))
        kept.update(report.kept)
        dropped.update(report.dropped)
        unknown.update(report.unknown)
        placeholders.update(report.placeholders)
        truncated_upstream.update(report.truncated_upstream)
        truncated_here.update(report.truncated_here)

    return {
        "alerts": len(alerts),
        "allowed_names": len(fields.ALLOWED),
        "dropped_names": len(fields.DROPPED),
        "names_seen_kept": len(kept),
        "names_seen_dropped": len(dropped),
        "unknown_names": dict(unknown),
        "kept_occurrences": sum(kept.values()),
        "dropped_occurrences": sum(dropped.values()),
        "placeholder_valued": sum(placeholders.values()),
        "truncated_upstream": dict(truncated_upstream.most_common()),
        "truncated_here": dict(truncated_here.most_common()),
        "never_seen": sorted(set(fields.ALLOWED_NAMES) - set(kept)),
    }


# --------------------------------------------------------------------------- #
# Who produced what, and what it rests on
# --------------------------------------------------------------------------- #

def enrichers(records: Sequence[BundleRecord]) -> dict:
    items: Counter = Counter()
    alerts: defaultdict[str, set] = defaultdict(set)
    for record in records:
        for item in record.bundle.items:
            items[item.source.enricher] += 1
            alerts[item.source.enricher].add(record.alert_id)
    return {enricher.name: {"version": enricher.version,
                            "items": items[enricher.name],
                            "alerts": len(alerts[enricher.name])}
            for enricher in all_enrichers()}


def assertions(records: Sequence[BundleRecord]) -> dict:
    by_operator: Counter = Counter()
    by_root: Counter = Counter()
    by_namespace: Counter = Counter()
    per_item: list[int] = []
    for record in records:
        for item in record.bundle.items:
            per_item.append(len(item.assertions))
            for assertion in item.assertions:
                by_operator[assertion.operator.value] += 1
                root = assertion.subject.split(".", 1)[0]
                by_root[root] += 1
                if root == "ref":
                    by_namespace[assertion.subject.split(".")[1]] += 1
    return {
        "total": sum(per_item),
        "per_item": _spread(per_item),
        "by_operator": dict(by_operator.most_common()),
        "by_root": dict(by_root.most_common()),
        "by_reference_namespace": dict(by_namespace.most_common()),
    }


def view_sizes(records: Sequence[BundleRecord]) -> dict:
    return {name.value: _spread([len(views.view(name, record.bundle)) for record in records])
            for name in views.ViewName}


def budget(records: Sequence[BundleRecord]) -> dict:
    lengths = [len(rendered_evidence(record.bundle.items, record.bundle.withheld))
               for record in records]
    at_item_ceiling = sum(1 for record in records if len(record.bundle.items) == MAX_ITEMS)
    withheld = [record for record in records if record.bundle.withheld is not None]
    return {
        "max_items": MAX_ITEMS,
        "max_chars": MAX_CHARS,
        "rendered_evidence_chars": _spread(lengths),
        "bundles_at_the_item_ceiling": at_item_ceiling,
        "bundles_that_withheld": len(withheld),
        "items_withheld": sum(record.bundle.withheld.count for record in withheld),
        "headroom_chars": MAX_CHARS - max(lengths) if lengths else MAX_CHARS,
    }


def rules(records: Sequence[BundleRecord]) -> dict:
    per_rule: defaultdict[str, list[int]] = defaultdict(list)
    for record in records:
        per_rule[record.bundle.alert.rule.title].append(event_derived(record))
    ranked = sorted(per_rule.items(), key=lambda entry: (statistics.median(entry[1]), entry[0]))
    return {
        "distinct_rules": len(per_rule),
        "thinnest": [{"rule": title, "alerts": len(counts),
                      "median_event_derived_items": float(statistics.median(counts))}
                     for title, counts in ranked[:5]],
        "richest": [{"rule": title, "alerts": len(counts),
                     "median_event_derived_items": float(statistics.median(counts))}
                    for title, counts in ranked[-5:]],
    }


# --------------------------------------------------------------------------- #
# The report
# --------------------------------------------------------------------------- #

def build_report(records: Sequence[BundleRecord]) -> dict:
    return {
        "report_version": REPORT_VERSION,
        "bundles": len(records),
        "evidence_items": sum(len(record.bundle.items) for record in records),
        "coverage": coverage(records),
        "field_policy": field_policy(),
        "enrichers": enrichers(records),
        "assertions": assertions(records),
        "views": view_sizes(records),
        "budget": budget(records),
        "rules": rules(records),
    }


def write_report(payload: dict, path: Path = paths.HEALTH_REPORT) -> int:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    path.write_bytes(text.encode("ascii"))
    return len(text.encode("ascii"))


def run() -> int:
    try:
        records = read_bundles()
    except FileNotFoundError as exc:
        print(f"FAIL  {exc}")
        return 1

    payload = build_report(records)
    cover = payload["coverage"]
    policy = payload["field_policy"]

    print(f"bundles           {payload['bundles']}")
    print(f"evidence items    {payload['evidence_items']} "
          f"(median {cover['items_per_alert']['median']} per alert, "
          f"{cover['kinds_per_alert']['median']} kinds)")

    derived = cover["event_derived_items"]
    print(f"\nevent-derived evidence per alert - the part that is about THIS alert")
    print(f"  min {derived['min']}, p10 {derived['p10']}, median {derived['median']}, "
          f"max {derived['max']}")
    thin = cover["thin"]
    print(f"  thin ({thin['criterion']}): {thin['count']} alert(s), "
          f"{thin['share']:.1%} of the corpus")
    for rule, count in thin["by_rule"].items():
        print(f"    {count} x {rule}")

    print("\nalerts carrying each kind")
    for kind, count in cover["alerts_carrying_each_kind"].items():
        bar = "#" * round(count / payload["bundles"] * 30)
        print(f"  {kind:<18} {count:>4}  {bar}")

    print(f"\nfield policy      {policy['names_seen_kept']} of {policy['allowed_names']} allowed "
          f"names seen, {policy['names_seen_dropped']} of {policy['dropped_names']} dropped names "
          f"seen, {len(policy['unknown_names'])} unknown")
    print(f"                  {sum(policy['truncated_upstream'].values())} value(s) already "
          f"shortened upstream, {policy['placeholder_valued']} placeholder-valued")

    assertion = payload["assertions"]
    print(f"\nassertions        {assertion['total']} "
          f"(median {assertion['per_item']['median']} per item); "
          + ", ".join(f"{root} {count}" for root, count in assertion["by_root"].items()))

    spend = payload["budget"]
    print(f"budget            {spend['bundles_at_the_item_ceiling']} bundle(s) at the "
          f"{spend['max_items']}-item ceiling, {spend['items_withheld']} item(s) withheld; "
          f"{spend['headroom_chars']:,} characters of headroom")

    written = write_report(payload)
    print(f"\nwrote {paths.relative(paths.HEALTH_REPORT)} ({written} bytes)")
    print("RESULT: ok")
    return 0
