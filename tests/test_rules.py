"""Offline tests for corpus.rules - the selection policy, on small synthetic rule files."""

from __future__ import annotations

import io
import zipfile

import pytest

from corpus import rules

CONFIG = rules.SigmaConfig(
    tag="r2026-07-01", asset="sigma_all_rules.zip",
    url="https://github.com/SigmaHQ/sigma/releases/download/r2026-07-01/sigma_all_rules.zip",
    license="DRL 1.1", path_prefix="rules/windows/", statuses=("stable", "test"), min_level="low",
)


def rule_yaml(rule_id: str, status: str = "test", level: str = "high",
              logsource: str = "category: process_creation") -> str:
    return f"""
title: Rule {rule_id[-4:]}
id: {rule_id}
status: {status}
logsource:
    product: windows
    {logsource}
detection:
    selection:
        Image|endswith: '\\\\evil.exe'
    condition: selection
level: {level}
"""


def make_asset(files: dict[str, str]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, text in files.items():
            archive.writestr(name, text)
    return buffer.getvalue()


def uid(n: int) -> str:
    return f"00000000-0000-0000-0000-{n:012d}"


def test_real_config_is_pinned():
    config = rules.load_config()
    assert config.tag in config.url
    assert config.statuses == ("stable", "test")
    assert config.min_level == "medium"


def test_selection_policy_applied_and_every_exclusion_counted():
    asset = make_asset({
        "rules/windows/process_creation/a.yml": rule_yaml(uid(1)),
        "rules/windows/process_creation/b.yml": rule_yaml(uid(2), status="experimental"),
        "rules/windows/process_creation/c.yml": rule_yaml(uid(3), level="informational"),
        "rules/windows/process_creation/d.yml": rule_yaml(uid(4), status="stable", level="low"),
        "rules/linux/process_creation/e.yml": rule_yaml(uid(5)).replace("product: windows", "product: linux"),
    })
    selected, excluded = rules.select_rules(asset, CONFIG)
    assert [str(s.rule.id) for s in selected] == [uid(1), uid(4)]
    assert excluded == {"status experimental": 1, "level informational": 1}


def test_selected_query_is_constrained_to_the_sysmon_log_source():
    selected, _ = rules.select_rules(make_asset({"rules/windows/x/a.yml": rule_yaml(uid(1))}), CONFIG)
    query = selected[0].query
    assert "Channel='Microsoft-Windows-Sysmon/Operational'" in query
    assert "EventID=1" in query


def test_rule_with_unmapped_log_source_is_excluded_not_run_against_everything():
    asset = make_asset({"rules/windows/x/a.yml": rule_yaml(uid(1), logsource="category: file_access")})
    selected, excluded = rules.select_rules(asset, CONFIG)
    assert selected == []
    assert excluded == {"log source not mapped": 1}


def test_unparseable_rule_file_is_counted():
    asset = make_asset({"rules/windows/x/bad.yml": "title: [unclosed"})
    selected, excluded = rules.select_rules(asset, CONFIG)
    assert selected == [] and excluded == {"parse error": 1}


def test_selection_is_deterministic_regardless_of_zip_order():
    files = {f"rules/windows/x/{n}.yml": rule_yaml(uid(n)) for n in (3, 1, 2)}
    first, _ = rules.select_rules(make_asset(files), CONFIG)
    second, _ = rules.select_rules(make_asset(dict(reversed(list(files.items())))), CONFIG)
    assert [str(s.rule.id) for s in first] == [str(s.rule.id) for s in second] == [uid(1), uid(2), uid(3)]


def test_url_must_contain_tag(tmp_path):
    bad = tmp_path / "sigma.toml"
    bad.write_text('[release]\ntag="r2026-07-01"\nasset="a.zip"\nurl="https://x/latest/a.zip"\nlicense="x"\n'
                   '[selection]\npath_prefix="rules/windows/"\nstatuses=["test"]\nmin_level="low"\n')
    with pytest.raises(rules.ConfigError, match="pinned"):
        rules.load_config(bad)