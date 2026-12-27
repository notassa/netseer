"""Step 0: every ACP rule and number in rules.py has a source, and no number is hardcoded elsewhere."""

from __future__ import annotations

import ast
from pathlib import Path

from netseer.src.engine.rules import RULES, SOURCES

ENGINE = Path(__file__).resolve().parents[1] / "src" / "engine"


def _module_numeric_assignments(path: Path) -> list[tuple[int, str]]:
    """Module-level assignments whose value is a bare numeric literal (int/float, not bool)."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    bad: list[tuple[int, str]] = []
    for node in tree.body:
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            value = node.value
            if isinstance(value, ast.Constant) and isinstance(value.value, (int, float)) \
                    and not isinstance(value.value, bool):
                bad.append((node.lineno, ast.unparse(value)))
    return bad


def test_every_source_has_url_and_quote():
    for sid, src in SOURCES.items():
        assert src.id == sid
        assert src.url.startswith("https://"), sid
        assert src.quote.strip(), sid


def test_every_rule_has_sources_and_how():
    for rid, rule in RULES.items():
        assert rule.id == rid
        assert rule.sources, rid
        assert rule.how.strip(), rid


def test_every_number_has_at_least_one_source():
    for rid, rule in RULES.items():
        for name, (_value, src_ids) in rule.numbers.items():
            assert src_ids, f"{rid}.{name} has no source"
            assert set(src_ids) <= set(SOURCES), f"{rid}.{name} -> {src_ids}"


def test_all_rule_source_ids_resolve():
    ids = {sid for rule in RULES.values() for sid in rule.sources}
    for rule in RULES.values():
        for _name, (_value, src_ids) in rule.numbers.items():
            ids.update(src_ids)
    assert ids <= set(SOURCES)


def test_no_module_level_numbers_in_engine_modules():
    for name in ("constants.py", "contextor.py", "scorer.py", "linker.py"):
        bad = _module_numeric_assignments(ENGINE / name)
        assert not bad, f"{name}: numeric module-level assignment at line {bad}"
