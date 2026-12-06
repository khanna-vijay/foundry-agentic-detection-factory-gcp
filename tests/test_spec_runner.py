import re
from pathlib import Path

import pytest

from foundry.sandbox import jsonpath
from foundry.sandbox.re2compat import SpecError, compile_pattern
from foundry.sandbox.spec_runner import SpecRunner, raw_fields, validate_spec


@pytest.mark.parametrize("pattern", [r"(a)\1", r"(?P<x>a)(?P=x)", r"foo(?=bar)", r"(?<!x)y", r"(?>ab)", r"a++",
                                     r"(?(1)a|b)"])
def test_non_re2_constructs_rejected(pattern):
    with pytest.raises(SpecError):
        compile_pattern(pattern)


def test_limits_and_valid_pattern():
    assert compile_pattern(r"^(?P<host>\S+) \[(?P<pid>\d+)\]$").groupindex.keys() == {"host", "pid"}
    with pytest.raises(SpecError):
        compile_pattern("a" * 3000)
    with pytest.raises(SpecError):
        compile_pattern("(a)" * 65)


def test_jsonpath_subset():
    doc = {"a": {"b": [{"c": 1}]}, "k y": 2}
    assert jsonpath.resolve(doc, jsonpath.parse_path("$.a.b[0].c")) == 1
    assert jsonpath.resolve(doc, jsonpath.parse_path("$['k y']")) == 2
    assert jsonpath.is_missing(jsonpath.resolve(doc, jsonpath.parse_path("$.a.z")))
    for bad in ("$..c", "$.a[*]", "$.a[?(@.c>0)]", "a.b"):
        with pytest.raises(SpecError):
            jsonpath.parse_path(bad)


def _spec(rules, **extra):
    return {"source_id": "t", "format": "x", "rules": rules, "cim_map": [], **extra}


def test_grok_with_dotted_fields_and_optional_tail():
    r = SpecRunner(_spec([{"type": "grok", "pattern": "^%{WORD:event.action} from %{IP:client.ip}"
                                                      "(?: port=%{INT:port})?$"}], types={"port": "int"}))
    p = r.parse("connected from 198.51.100.4 port=443")
    assert p.matched and p.fields == {"event.action": "connected", "client.ip": "198.51.100.4", "port": 443}
    assert r.parse("connected from 198.51.100.4").fields.keys() == {"event.action", "client.ip"}


def test_kv_quoted_values_and_required_keys():
    r = SpecRunner(_spec([{"type": "kv", "required": ["a", "b"]}]))
    p = r.parse('a=1 msg="geo block here" b=x')
    assert p.matched and p.fields == {"a": "1", "msg": "geo block here", "b": "x"}
    assert not r.parse("a=1 c=2").matched


def test_csv_embedded_comma(specs, bundles):
    r = SpecRunner(specs["src-badge-01"])
    p = r.parse('2026-12-05T00:00:00Z,B-10001,bruno,"Lab, North",granted')
    assert p.matched and p.fields["door"] == "Lab, North"
    assert not r.parse("2026-12-05T00:00:00Z,B-1,only-three").matched


def test_chained_rules_drop_intermediate_field_and_type(specs, bundles):
    r = SpecRunner(specs["src-aicode-01"])
    p = r.parse(bundles["src-aicode-01"].heldout[0].text)
    assert p.matched and "payload" not in p.fields
    assert isinstance(p.fields["pid"], int) and "tool.cwd" in p.fields
    assert "payload" not in raw_fields(specs["src-aicode-01"])


def test_type_errors_are_counted():
    r = SpecRunner(_spec([{"type": "regex", "pattern": r"^(?P<n>\S+)$"}], types={"n": "int"}))
    assert r.parse("12").type_errors == []
    assert r.parse("twelve").type_errors and r.parse("twelve").fields["n"] == "twelve"


def test_specs_are_data_only():
    assert validate_spec(_spec([{"type": "python", "code": "__import__('os').system('id')"}]))
    sandbox = Path(__file__).resolve().parent.parent / "foundry" / "sandbox"
    source = "\n".join(p.read_text() for p in sandbox.glob("*.py"))
    for banned in (r"(?<![\w.])eval\(", r"(?<![\w.])exec\(", r"subprocess", r"os\.system", r"__import__"):
        assert not re.search(banned, source), banned
