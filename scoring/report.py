"""Render one scored split for people: report.md, figure1.svg, figure2.svg.

Everything here is derived from results.json alone, so a report can always be regenerated and
can never contain a number the results do not. Formatting follows scoring spec Section 5:
  M3  every rate with its numerator and denominator: "0.5 (1 / 2)"
  M4  a zero denominator: "undefined (0 / 0)"
  M5  an interval: "[0.25, 0.75]", or "not estimable"
  M8  confidence is never called calibrated
and Section 7: the notes C1, C2, C3 and C8 travel with the tables they qualify.

The figures are hand-written SVG (no plotting library, so nothing new to install): a fixed
three-slot colour order, validated for all pairs; a shape per group as well as a colour, and
every point labelled, so identity never rests on colour alone.
"""

from __future__ import annotations

import json
from pathlib import Path
from xml.sax.saxutils import escape

from scoring.paths import CONFIGURATIONS, LENIENT

# Headline order: each lenient variant directly after the row it varies (spec Table 4).
HEADLINE_ORDER = ("bare", "evidence", "verified", "verified-lenient", "full", "full-lenient")

NOTES = {
    "C1": "The verifier's agreement with human judgement was not measured (verifier spec 11.9). "
          "'Rejected' means 'failed rule Vn', never 'was wrong'.",
    "C2": "bare -> evidence measures evidence AND the citation requirement together "
          "(triage spec 7.3), never evidence alone.",
    "C3": "evidence, verified and full are one model response per alert (triage spec 7.2); "
          "differences between them are the verifier's and the policy's.",
    "M8": "confidence is a coarse signal with few distinct values, not a calibrated probability.",
}


# ---- formatting -----------------------------------------------------------------------------

def rate(r: dict) -> str:
    if r["value"] is None:
        return f"undefined ({r['numerator']} / {r['denominator']})"
    return f"{r['value']:g} ({r['numerator']} / {r['denominator']})"


def interval(ci: dict | None) -> str:
    return "not estimable" if ci is None else f"[{ci['low']:g}, {ci['high']:g}]"


def table(header: list[str], rows: list[list]) -> list[str]:
    lines = ["| " + " | ".join(header) + " |", "|" + "|".join("---" for _ in header) + "|"]
    lines += ["| " + " | ".join(str(c) for c in row) + " |" for row in rows]
    return lines + [""]


def rate_rows(rows: dict, order) -> tuple[list[list], list[list]]:
    rates, counts = [], []
    for name in order:
        if name not in rows:
            continue
        row = rows[name]
        r, ci = row["rates"], row.get("ci95", {})
        label = f"{name} *(secondary)*" if name in LENIENT else name
        rates.append([label, rate(r["coverage"]), interval(ci.get("coverage")),
                      rate(r["precision"]), interval(ci.get("precision")),
                      rate(r["benign_precision"]), interval(ci.get("benign_precision")),
                      rate(r["recall_covered"]), interval(ci.get("recall_covered")),
                      rate(r["recall_overall"]), rate(r["selective_risk"])])
        c = row["confusion_on_covered"]
        counts.append([label, row["alerts"], row["covered"], row["abstained"],
                       row["missing_predictions"], c["tp"], c["fp"], c["tn"], c["fn"],
                       row["errors_including_missing"]])
    return rates, counts


RATE_HEADER = ["configuration", "coverage", "95% CI", "precision (malicious)", "95% CI",
               "benign-decision precision", "95% CI", "recall (covered)", "95% CI",
               "recall (all malicious)", "selective risk"]
COUNT_HEADER = ["configuration", "alerts", "covered", "abstained", "missing", "TP", "FP", "TN",
                "FN", "errors incl. missing"]


# ---- the markdown report ----------------------------------------------------------------------

def render_markdown(results: dict, manifest: dict) -> str:
    t1 = results["table1_corpus"]
    split = manifest["split"]
    share = f"{t1['malicious']} / {t1['alerts']}"
    out = [f"# Module 5 results - {split} split",
           "",
           f"Run `{manifest['run_id']}`, scoring spec {manifest['scoring_spec_version']}, "
           f"{manifest['alerts_scored']} alerts. Generated from `results.json`; every input is "
           "fingerprinted in `manifest.json`.",
           ""]
    if split == "dev":
        out += ["**This is the dev split: a rehearsal of the pipeline, secondary to test "
                "(scoring spec D1).**", ""]

    out += ["## Table 1 - The corpus as scored", ""]
    ex = t1["exclusions_whole_corpus"]
    out += table(["", "count"], [
        ["alerts", t1["alerts"]], ["malicious", t1["malicious"]], ["benign", t1["benign"]],
        ["real", t1["real"]], ["look-alike", t1["lookalike"]], ["pairs", t1["pairs"]],
        ["look-alikes from held-out templates", t1["lookalikes_from_held_out_templates"]],
        ["quarantine (never scored)", t1["quarantine_size"]],
        ["exclusions, whole corpus", ex["alerts_excluded"]]])
    out += [f"Held-out templates: {', '.join(t1['held_out_templates']) or 'none'}. "
            f"Exclusions by labeller and rule: `{json.dumps(ex['by_labeller_and_rule'], sort_keys=True)}`. "
            f"Labelling agreement as recorded: `{json.dumps(t1['labelling_agreement'], sort_keys=True)}`.", ""]

    out += ["## Table 2 - Completeness", ""]
    t2 = results["table2_completeness"]["configurations"]
    out += table(["configuration", "alerts", "verdicts", "failures", "failures by kind"],
                 [[n, t2[n]["alerts"], t2[n]["verdicts"], t2[n]["failures"],
                   ", ".join(f"{k} {v}" for k, v in t2[n]["failures_by_kind"].items()) or "none"]
                  for n in CONFIGURATIONS])

    headline = {**results["table3_headline"]["rows"], **results["table4_lenient"]["rows"]}
    rates, counts = rate_rows(headline, HEADLINE_ORDER)
    out += ["## Tables 3 and 4 - Headline, with the declared sensitivity variant", "",
            f"Malicious share of this split: {share} (C8: read precision against Table 5). "
            "Rows marked *secondary* are the lenient variant (verifier spec T6), placed beside "
            "the row they vary; no conclusion rests on them alone.", ""]
    out += table(RATE_HEADER, rates) + table(COUNT_HEADER, counts)
    out += [f"*{NOTES['C2']}* *{NOTES['C3']}*", ""]

    rates, counts = rate_rows(results["table5_baselines"]["rows"],
                              ("all-malicious", "all-benign", "always-abstain", "random",
                               "rule-severity"))
    out += ["## Table 5 - Baselines", "",
            "`rule-severity` is what Sigma alone gives a SOC: the bar a configuration has to clear.", ""]
    out += table(RATE_HEADER, rates) + table(COUNT_HEADER, counts)

    out += ["## Table 6 - What each step changed", "",
            "Counts of alerts. *Withdrawn*: committed before, abstained after. *Kept*: "
            "committed before and after. Split by whether the earlier decision was correct.", ""]
    steps = results["table6_transitions"]["steps"]
    out += table(["step", "withdrawn: correct", "withdrawn: wrong", "kept: correct", "kept: wrong",
                  "newly committed", "direction changed", "committed then missing"],
                 [[name, s["withdrawn"]["correct"], s["withdrawn"]["wrong"], s["kept"]["correct"],
                   s["kept"]["wrong"], s["newly_committed"], s["direction_changed"],
                   s["committed_then_missing"]] for name, s in steps.items()])
    for name, s in steps.items():
        cols = ("correct", "wrong", "abstained", "missing")
        out += [f"**{name}** (rows: before, columns: after)", ""]
        out += table(["before \\ after", *cols],
                     [[b, *(s["matrix"][b][a] for a in cols)] for b in cols])

    out += ["## Table 7 - Look-alike pairs", ""]
    t7 = results["table7_pairs"]["rows"]
    out += table(["configuration", "pairs", "both correct", "same decision for both",
                  "pairs with an abstention"],
                 [[n, t7[n]["pairs_scored"], rate(t7[n]["both_correct"]),
                   rate(t7[n]["same_decision_for_both"]), t7[n]["pairs_with_an_abstention"]]
                  for n in CONFIGURATIONS])

    out += ["## Table 8 - Slices", ""]
    t8 = results["table8_slices"]["rows"]
    slice_rows = []
    for n in CONFIGURATIONS:
        for dimension in ("origin", "template"):
            for key, row in t8[n][dimension].items():
                r = row["rates"]
                slice_rows.append([n, f"{dimension}: {key}", row["alerts"], rate(r["coverage"]),
                                   rate(r["precision"]), rate(r["benign_precision"]),
                                   row["errors_including_missing"]])
    out += table(["configuration", "slice", "alerts", "coverage", "precision (malicious)",
                  "benign-decision precision", "errors incl. missing"], slice_rows)

    out += ["## Table 9 - Confidence", "", f"*{NOTES['M8']}*", ""]
    t9 = results["table9_confidence"]
    conf_rows = [[n, level, v["covered"], v["correct"], v["wrong"]]
                 for n in CONFIGURATIONS
                 for level, v in t9["rows"][n]["by_confidence"].items()]
    out += table(["configuration", "confidence", "covered", "correct", "wrong"], conf_rows or [["-", "-", 0, 0, 0]])
    for n in CONFIGURATIONS:
        curve = t9["rows"][n]["risk_coverage"]
        if curve.get("available"):
            points = "; ".join(f"{p['coverage']:g}: {p['selective_risk']}" for p in curve["curve"])
            out += [f"Risk-coverage, {n} (coverage: selective risk): {points}."]
        else:
            out += [f"Risk-coverage, {n}: not available ({curve.get('note', '')})."]
    out += ["", f"*{t9['notes'][1]}.*", ""]

    t10 = results["table10_verifier"]
    out += ["## Table 10 - What the verifier did", "", f"*{NOTES['C1']}*", ""]
    out += table(["", "count"], [
        ["verdicts checked", t10["verdicts_checked"]], ["claims", t10["claims"]],
        ["supported", t10["supported"]], ["rejected", t10["rejected"]],
        ["supported under lenient (secondary)", t10["supported_lenient"]],
        ["claims with no anchor (V2 passes vacuously)", t10["claims_without_anchor"]]])
    out += table(["rule", "rejected (any reason)", "rejected (primary reason)"],
                 [[r, t10["rejected_by_rule_any"][r], t10["rejected_by_rule_primary"][r]]
                  for r in ("V1", "V2", "V3", "V4")])
    out += table(["claims pointing", "claims", "supported", "supported under lenient"],
                 [[d, v["claims"], v["supported"], v["supported_lenient"]]
                  for d, v in t10["by_direction"].items()])
    for key, label in (("v3_terms_by_family", "Judgement terms causing V3 rejections, by family"),
                       ("v3_exemptions_applied", "V3 exemptions applied"),
                       ("shape_all", "Shape over all claims"),
                       ("shape_supported", "Shape over supported claims"),
                       ("reason_agrees", "Model's abstain reason agrees with its claims (Q3)")):
        out += [f"{label}: `{json.dumps(t10[key], sort_keys=True)}`."]
    out += [f"Policy reasons: `{json.dumps(t10['policy_reason'], sort_keys=True)}`.", ""]

    if "table_s2_1" in results:
        out += render_s2_1(results["table_s2_1"])

    out += ["## Figures", "", "![Figure 1 - Coverage against precision](figure1.svg)", "",
            "*Figure 1 - Coverage against precision (malicious), with 95% bootstrap intervals "
            "on both axes. A point whose precision is undefined sits below the axis, hollow. Points "
            "that coincide are drawn side by side and share one label; the tables hold the values.*", "",
            "![Figure 2 - Why claims were rejected](figure2.svg)", "",
            f"*Figure 2 - Rejected claims by primary reason. {NOTES['C1']}*", ""]
    return "\n".join(out)


def render_s2_1(t: dict) -> list[str]:
    """Study 2 spec section 7: the effect of verification, with paired intervals."""
    out = ["## Table S2-1 - The effect of verification (Study 2)", "",
           f"*Declared in {t['declared_in']} before any Study 2 output existed. Differences use a "
           "95% paired bootstrap (2,000 resamples, seed 20260920). A hypothesis is supported only "
           "when the interval lies wholly above zero.*", ""]
    from scoring.study2 import COMPARISONS
    rows = []
    # In declared order (H1 first), not the alphabetical order results.json stores keys in.
    for key in [k for k, *_ in COMPARISONS if k in t["comparisons"]]:
        c = t["comparisons"][key]
        d = c["precision_difference"]
        diff = "not estimable" if d is None else (
            f"{d['point']:+g} [{d['ci95_low']:+g}, {d['ci95_high']:+g}]")
        after, before = t["arms"][c["after"]], t["arms"][c["before"]]
        rows.append([f"{c['after']} vs {c['before']}",
                     rate(before["rates"]["precision"]), rate(after["rates"]["precision"]), diff,
                     rate(before["rates"]["coverage"]), rate(after["rates"]["coverage"]),
                     c["withdrawn_correct"], c["withdrawn_wrong"],
                     f"{c['hypothesis']}: {c['verdict']}" if c["hypothesis"] else "-"])
    out += table(["comparison", "precision before", "precision after", "difference [95% paired]",
                  "coverage before", "coverage after", "withdrawn: correct", "withdrawn: wrong",
                  "hypothesis"], rows)
    out += [f"*{NOTES['C1']}*", ""]
    return out


# ---- figures ----------------------------------------------------------------------------------

INK, MUTED, GRID, SURFACE = "#0b0b0b", "#52514e", "#e4e3df", "#fcfcfb"
GROUPS = {  # fixed slot order, first three slots: validated for all pairs (scatter)
    "configuration": ("#2a78d6", "circle"),
    "lenient (secondary)": ("#eb6834", "diamond"),
    "baseline": ("#1baf7a", "square"),
}


def _marker(shape: str, x: float, y: float, colour: str, hollow: bool) -> str:
    fill = SURFACE if hollow else colour
    style = f'fill="{fill}" stroke="{colour}" stroke-width="2"'
    if shape == "circle":
        return f'<circle cx="{x:.1f}" cy="{y:.1f}" r="5" {style}/>'
    if shape == "square":
        return f'<rect x="{x - 4.5:.1f}" y="{y - 4.5:.1f}" width="9" height="9" rx="1" {style}/>'
    return (f'<polygon points="{x:.1f},{y - 6:.1f} {x + 6:.1f},{y:.1f} {x:.1f},{y + 6:.1f} '
            f'{x - 6:.1f},{y:.1f}" {style}/>')


def figure1_svg(results: dict) -> str:
    w, h, left, right, top, bottom = 720, 520, 70, 170, 30, 130
    pw, ph = w - left - right, h - top - bottom
    sx = lambda v: left + v * pw                                       # noqa: E731
    sy = lambda v: top + (1 - v) * ph                                  # noqa: E731
    parts = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" width="{w}" '
             f'height="{h}" font-family="system-ui, sans-serif" font-size="12">',
             f'<title>Figure 1 - Coverage against precision</title>',
             f'<rect width="{w}" height="{h}" fill="{SURFACE}"/>']
    for tick in (0, 0.25, 0.5, 0.75, 1):
        parts += [f'<line x1="{sx(0)}" y1="{sy(tick):.1f}" x2="{sx(1)}" y2="{sy(tick):.1f}" stroke="{GRID}"/>',
                  f'<text x="{left - 8}" y="{sy(tick) + 4:.1f}" text-anchor="end" fill="{MUTED}">{tick:g}</text>',
                  f'<line x1="{sx(tick):.1f}" y1="{top}" x2="{sx(tick):.1f}" y2="{sy(0)}" stroke="{GRID}"/>',
                  f'<text x="{sx(tick):.1f}" y="{sy(0) + 18}" text-anchor="middle" fill="{MUTED}">{tick:g}</text>']
    parts += [f'<text x="{left + pw / 2}" y="{h - 44}" text-anchor="middle" fill="{INK}">coverage (share of alerts decided)</text>',
              f'<text transform="translate(18 {top + ph / 2}) rotate(-90)" text-anchor="middle" fill="{INK}">precision (malicious)</text>',
              f'<text x="{left}" y="{h - 12}" fill="{MUTED}">Hollow, below the axis: precision undefined (no malicious decision).</text>']
    groups = [("configuration", results["table3_headline"]["rows"]),
              ("lenient (secondary)", results["table4_lenient"]["rows"]),
              ("baseline", results["table5_baselines"]["rows"])]
    undefined_slot = 0
    labels: dict[tuple[int, int], list[str]] = {}          # coincident points share one label
    for group, rows in groups:
        colour, shape = GROUPS[group]
        for name, row in rows.items():
            cov, prec = row["rates"]["coverage"]["value"] or 0.0, row["rates"]["precision"]["value"]
            ci = row.get("ci95", {})
            x = sx(cov)
            if prec is None:
                y = sy(0) + 40 + 16 * (undefined_slot % 2)
                undefined_slot += 1
            else:
                y = sy(prec)
                if ci.get("precision"):
                    parts.append(f'<line x1="{x:.1f}" y1="{sy(ci["precision"]["low"]):.1f}" x2="{x:.1f}" '
                                 f'y2="{sy(ci["precision"]["high"]):.1f}" stroke="{colour}" stroke-width="1.5"/>')
            if ci.get("coverage"):
                parts.append(f'<line x1="{sx(ci["coverage"]["low"]):.1f}" y1="{y:.1f}" '
                             f'x2="{sx(ci["coverage"]["high"]):.1f}" y2="{y:.1f}" stroke="{colour}" stroke-width="1.5"/>')
            here = labels.setdefault((round(x), round(y)), [])
            # coincident points are drawn side by side, 8px apart, so no shape hides another
            parts.append(f'<g><title>{escape(name)}: coverage {cov:g}, precision '
                         f'{"undefined" if prec is None else f"{prec:g}"}</title>'
                         + _marker(shape, x + 8 * len(here), y, colour, prec is None) + '</g>')
            here.append(name)
    for (x, y), names in sorted(labels.items()):
        anchor, dx = ("end", -9) if x > left + pw * 0.8 else ("start", 9 + 8 * (len(names) - 1))
        for i, name in enumerate(names):
            parts.append(f'<text x="{x + dx}" y="{y - 7 - 13 * (len(names) - 1 - i)}" '
                         f'text-anchor="{anchor}" fill="{INK}" font-size="11">{escape(name)}</text>')
    lx = w - right + 20
    for i, (group, (colour, shape)) in enumerate(GROUPS.items()):
        ly = top + 10 + i * 22
        parts += [_marker(shape, lx, ly, colour, False),
                  f'<text x="{lx + 12}" y="{ly + 4}" fill="{INK}">{escape(group)}</text>']
    parts.append("</svg>")
    return "\n".join(parts) + "\n"


def figure2_svg(results: dict) -> str:
    t10 = results["table10_verifier"]
    counts = [(r, t10["rejected_by_rule_primary"][r]) for r in ("V1", "V2", "V3", "V4")]
    peak = max([c for _, c in counts] + [1])
    w, h, left, top, bottom = 520, 300, 60, 30, 60
    pw, ph = w - left - 30, h - top - bottom
    band = pw / len(counts)
    parts = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" width="{w}" '
             f'height="{h}" font-family="system-ui, sans-serif" font-size="12">',
             '<title>Figure 2 - Rejected claims by primary reason</title>',
             f'<rect width="{w}" height="{h}" fill="{SURFACE}"/>',
             f'<line x1="{left}" y1="{top + ph}" x2="{left + pw}" y2="{top + ph}" stroke="{MUTED}"/>']
    for i, (rule, count) in enumerate(counts):
        bar_h = ph * count / peak
        x = left + i * band + band * 0.25
        y = top + ph - bar_h
        parts += [f'<g><title>{rule}: {count} claim(s)</title>'
                  f'<rect x="{x:.1f}" y="{y:.1f}" width="{band * 0.5:.1f}" height="{bar_h:.1f}" '
                  f'rx="{4 if bar_h >= 8 else 0}" fill="#2a78d6"/></g>',
                  f'<text x="{x + band * 0.25:.1f}" y="{y - 6:.1f}" text-anchor="middle" fill="{INK}">{count}</text>',
                  f'<text x="{x + band * 0.25:.1f}" y="{top + ph + 18}" text-anchor="middle" fill="{INK}">{rule}</text>']
    parts += [f'<text x="{left + pw / 2}" y="{h - 14}" text-anchor="middle" fill="{MUTED}">'
              f'primary reason for rejection ({t10["rejected"]} rejected of {t10["claims"]} claims)</text>',
              "</svg>"]
    return "\n".join(parts) + "\n"


# ---- writing ----------------------------------------------------------------------------------

def _write(text: str, path: Path) -> None:
    with path.open("w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)


def render(out_dir: Path) -> list[Path]:
    results = json.loads((out_dir / "results.json").read_text(encoding="utf-8"))
    manifest = json.loads((out_dir / "manifest.json").read_text(encoding="utf-8"))
    written = []
    for name, text in (("report.md", render_markdown(results, manifest)),
                       ("figure1.svg", figure1_svg(results)),
                       ("figure2.svg", figure2_svg(results))):
        _write(text, out_dir / name)
        written.append(out_dir / name)
    return written
