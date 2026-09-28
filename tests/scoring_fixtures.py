"""A tiny, complete project in a temporary directory, for the Module 5 tests.

Not collected as tests itself (no `test_` prefix). Every Module 5 test builds its world from
here, so no test ever reads the real data/alerts/labels.jsonl (scoring spec, rule D2).

The world:
  dev         r0 r1 r2
  test        r3 r4 r5 r6, twin t0 of r3 (template LT-01), twin t1 of r4 (LT-02, held out)
  quarantine  r7
  labels      test: r3 malicious, t0 benign, r4 benign, t1 malicious, r5 malicious, r6 malicious
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from corpus import split as corpus_split
from corpus.models import compute_alert_id
from scoring import SPEC_VERSION
from scoring.paths import CONFIGURATIONS, Paths

TS = datetime(2020, 10, 18, 19, 50, 9, tzinfo=timezone.utc)
RUN_ID = "t4-fixture-000000000000"


def make_alert(n: int, origin: str = "real", parent: str | None = None,
               template: str | None = None) -> dict:
    event = {"CommandLine": f"tool.exe --{origin} {n}"}
    provenance = ({"dataset": "SDWIN-201018195009", "source_file": "events.json",
                   "record_index": n, "template_id": None, "derived_from": None}
                  if origin == "real" else
                  {"dataset": None, "source_file": None, "record_index": None,
                   "template_id": template, "derived_from": parent})
    return {"alert_id": compute_alert_id("r1", TS, "WKST-01", event), "origin": origin,
            "rule": {"rule_id": "r1", "title": "Rule", "level": "high", "tags": []},
            "timestamp": "2020-10-18T19:50:09Z", "host": "WKST-01", "user": "frodo",
            "event": event, "provenance": provenance}


def make_label(alert_id: str, value: str, split: str) -> dict:
    return {"alert_id": alert_id, "label": value, "label_source": "manual_review",
            "rationale": "Protocol R3: decided from the command line and its parent process",
            "attack_techniques": [], "pair_id": None, "split": split,
            "labelled_by": "mansi", "labelled_at": "2026-09-19T00:00:00Z"}


def write_jsonl(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(r, sort_keys=True) + "\n" for r in rows), encoding="utf-8")


def write_json(path: Path, obj) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, sort_keys=True), encoding="utf-8")


class World:
    """Ids by name (`world.id["r3"]`) and the Paths of the project."""

    def __init__(self, root: Path):
        self.paths = Paths(root)
        real = {f"r{n}": make_alert(n) for n in range(8)}
        twins = {"t0": make_alert(0, "lookalike", real["r3"]["alert_id"], "LT-01"),
                 "t1": make_alert(1, "lookalike", real["r4"]["alert_id"], "LT-02")}
        self.alerts = {**real, **twins}
        self.id = {name: a["alert_id"] for name, a in self.alerts.items()}
        self.side = {"r0": "dev", "r1": "dev", "r2": "dev", "r3": "test", "r4": "test",
                     "r5": "test", "r6": "test", "t0": "test", "t1": "test", "r7": "quarantine"}
        self.truth = {"r0": "malicious", "r1": "malicious", "r2": "benign",
                      "r3": "malicious", "t0": "benign", "r4": "benign", "t1": "malicious",
                      "r5": "malicious", "r6": "malicious"}
        write_jsonl(self.paths.real, list(real.values()))
        write_jsonl(self.paths.lookalike, list(twins.values()))
        write_json(self.paths.quarantine, {"alert_ids": [self.id["r7"]]})
        self.write_labels()
        self.write_split()
        self.paths.spec.parent.mkdir(parents=True, exist_ok=True)
        self.paths.spec.write_text(f"**Version:** {SPEC_VERSION}\n", encoding="utf-8")

    def write_labels(self) -> None:
        write_jsonl(self.paths.labels, [make_label(self.id[n], v, self.side[n])
                                        for n, v in self.truth.items()])

    def write_split(self) -> None:
        assignment = {self.id[n]: s for n, s in self.side.items()}
        write_json(self.paths.split, {"assignment": assignment, "held_out_templates": ["LT-02"],
                                      "test_set_sha256": corpus_split.test_fingerprint(assignment)})

    def write_decisions(self, finals: dict[str, str | None] | None = None,
                        configs=CONFIGURATIONS) -> Path:
        """One decision record per alert per configuration, quarantine included (as the real
        production pass does). `finals` maps a name to a decision, or None for a failure."""
        finals = finals or {}
        records = []
        for config in configs:
            for name in self.alerts:
                final = finals.get(name, "abstain")
                record = {"alert_id": self.id[name], "configuration": config,
                          "verifier_applied": config in ("verified", "full"), "confidence": 0.7,
                          "claims": [], "policy_reason": None, "shape_all": "descriptive",
                          "shape_supported": "descriptive", "reason_agrees": "true"}
                record.update({"final_decision": final} if final
                              else {"failure": {"kind": "not_json"}})
                records.append(record)
        run_dir = self.paths.decisions / RUN_ID
        write_jsonl(run_dir / "decisions.jsonl", records)
        return run_dir

    def write_predictions(self, name: str, decisions: dict[str, str],
                          confidence: float = 0.7, config: str | None = None) -> Path:
        """predictions-<name>.jsonl in Module 4's format. An alert left out of `decisions` has
        no prediction - exactly what production.py does with a failed record."""
        run_dir = self.paths.decisions / RUN_ID
        write_jsonl(run_dir / f"predictions-{name}.jsonl",
                    [{"alert_id": self.id[n], "decision": d, "confidence": confidence,
                      "config": config or name} for n, d in decisions.items()])
        return run_dir

    def write_run(self, finals: dict[str, str | None] | None = None) -> Path:
        """Decisions AND the six prediction files exactly as verifier/production.py would write
        them (every alert with a final decision, failures omitted), plus a clean dev
        calibration: a project that `python -m scoring check` calls ready."""
        finals = {name: "abstain" for name in self.alerts} | (finals or {})
        run_dir = self.write_decisions(finals)
        for name in ("bare", "evidence", "verified", "full", "verified-lenient", "full-lenient"):
            self.write_predictions(name, {n: d for n, d in finals.items() if d})
        write_json(self.paths.baselines_summary,
                   {"split": "dev", "alerts": 3, "calibration": [
                       {"baseline": "all-malicious", "expectation": "e", "observed": "o", "ok": True}]})
        return run_dir
