"""
Behavioral simulator: evaluates a parsed Sigma-style rule against a
corpus of sample log events, so drift can be measured by *what the
rule actually catches*, not just by textual diff of the YAML.

This is the part that catches the drift that matters most in practice:
a vendor renames a field, a new process name variant ships, an
analyst "cleans up" a condition -- and the rule silently stops firing
on real attack telemetry. A pure text/YAML diff won't show you that;
running both rule versions against the same event corpus will.

Supported condition grammar (case-insensitive keywords):
    <selection>                  -- reference to a selection block
    not <expr>
    <expr> and <expr>
    <expr> or <expr>
    ( <expr> )
    1 of <prefix>*                -- true if >=1 selection matching prefix* matches
    all of <prefix>*              -- true if all selections matching prefix* match
    1 of them / all of them       -- prefix* over every selection in the rule

Supported selection matching:
    A selection maps field -> value (or list of values, OR'd together).
    A selection may also be a list of such maps (OR'd together).
    All fields within one map are AND'd together.

Field modifiers (field|modifier):
    contains, startswith, endswith, re, all, base64, cased
    (base64/cased are accepted for spec-compatibility; base64 decodes
    the event field before contains-matching, cased makes string
    comparison case-sensitive -- default matching is case-insensitive)

Plain string values support '*' as a wildcard (fnmatch-style).
"""

from __future__ import annotations

import base64
import fnmatch
import re as re_module
from dataclasses import dataclass
from typing import Any, Dict, List, Union

from .models import MatchDelta, Rule

SelectionValue = Union[str, int, float, bool, list]


class ConditionError(ValueError):
    pass


# --------------------------------------------------------------------------
# Field / selection matching
# --------------------------------------------------------------------------

def _get_event_value(event: Dict[str, Any], field_name: str) -> Any:
    return event.get(field_name)


def _wildcard_match(pattern: str, value: str, cased: bool) -> bool:
    if not cased:
        pattern, value = pattern.lower(), value.lower()
    return fnmatch.fnmatchcase(value, pattern)


def _scalar_match(modifier: str, cased: bool, expected: Any, actual: Any) -> bool:
    if actual is None:
        return False
    actual_str = str(actual)
    expected_str = str(expected)

    if modifier == "contains":
        a, e = (actual_str, expected_str) if cased else (actual_str.lower(), expected_str.lower())
        return e in a
    if modifier == "startswith":
        a, e = (actual_str, expected_str) if cased else (actual_str.lower(), expected_str.lower())
        return a.startswith(e)
    if modifier == "endswith":
        a, e = (actual_str, expected_str) if cased else (actual_str.lower(), expected_str.lower())
        return a.endswith(e)
    if modifier == "re":
        flags = 0 if cased else re_module.IGNORECASE
        return re_module.search(expected_str, actual_str, flags) is not None
    if modifier == "base64":
        try:
            decoded = base64.b64decode(actual_str, validate=False).decode("utf-8", errors="ignore")
        except Exception:
            decoded = ""
        a, e = (decoded, expected_str) if cased else (decoded.lower(), expected_str.lower())
        return e in a
    # default / plain equality with wildcard support
    if "*" in expected_str or "?" in expected_str:
        return _wildcard_match(expected_str, actual_str, cased)
    if cased:
        return actual_str == expected_str
    return actual_str.lower() == expected_str.lower()


def _match_field(field_key: str, expected: SelectionValue, event: Dict[str, Any]) -> bool:
    parts = field_key.split("|")
    field_name = parts[0]
    modifiers = parts[1:]
    cased = "cased" in modifiers
    require_all = "all" in modifiers
    real_modifiers = [m for m in modifiers if m not in ("cased", "all")]
    modifier = real_modifiers[0] if real_modifiers else "plain"

    actual = _get_event_value(event, field_name)

    expected_list = expected if isinstance(expected, list) else [expected]
    results = [_scalar_match(modifier, cased, exp, actual) for exp in expected_list]

    if require_all:
        return all(results) if results else False
    return any(results) if results else False


def _match_selection_map(sel_map: Dict[str, Any], event: Dict[str, Any]) -> bool:
    if not sel_map:
        return False
    return all(_match_field(k, v, event) for k, v in sel_map.items())


def match_selection(selection: Any, event: Dict[str, Any]) -> bool:
    """A selection is either a single field-map, or a list of field-maps (OR'd)."""
    if isinstance(selection, list):
        return any(_match_selection_map(m, event) for m in selection if isinstance(m, dict))
    if isinstance(selection, dict):
        return _match_selection_map(selection, event)
    raise ConditionError(f"Unsupported selection shape: {type(selection)}")


# --------------------------------------------------------------------------
# Condition tokenizing / parsing
# --------------------------------------------------------------------------

_TOKEN_RE = re_module.compile(
    r"""
    \s*(?:
        (?P<lparen>\()
      | (?P<rparen>\))
      | (?P<all_of>all\s+of\s+them\b)
      | (?P<one_of>1\s+of\s+them\b)
      | (?P<all_of_pat>all\s+of\s+([A-Za-z0-9_\*]+))
      | (?P<one_of_pat>1\s+of\s+([A-Za-z0-9_\*]+))
      | (?P<and>\band\b)
      | (?P<or>\bor\b)
      | (?P<not>\bnot\b)
      | (?P<ident>[A-Za-z_][A-Za-z0-9_]*)
    )
    """,
    re_module.VERBOSE | re_module.IGNORECASE,
)


@dataclass
class _Token:
    kind: str
    value: str


def _tokenize(condition: str) -> List[_Token]:
    tokens: List[_Token] = []
    pos = 0
    length = len(condition)
    while pos < length:
        if condition[pos].isspace():
            pos += 1
            continue
        m = _TOKEN_RE.match(condition, pos)
        if not m or m.end() == pos:
            raise ConditionError(f"Cannot parse condition near: {condition[pos:pos+20]!r}")
        kind = m.lastgroup
        tokens.append(_Token(kind=kind, value=m.group().strip()))
        pos = m.end()
    return tokens


class _Parser:
    """Recursive-descent parser producing a callable bool evaluator.

    Grammar (lowest to highest precedence): OR, AND, NOT, atom.
    """

    def __init__(self, tokens: List[_Token], selections: Dict[str, Any]):
        self.tokens = tokens
        self.pos = 0
        self.selections = selections

    def _peek(self):
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def _advance(self):
        tok = self._peek()
        self.pos += 1
        return tok

    def parse(self):
        expr = self._parse_or()
        if self._peek() is not None:
            raise ConditionError(f"Unexpected token: {self._peek().value!r}")
        return expr

    def _parse_or(self):
        left = self._parse_and()
        while self._peek() and self._peek().kind == "or":
            self._advance()
            right = self._parse_and()
            left = (lambda l=left, r=right: (lambda ev: l(ev) or r(ev)))()
        return left

    def _parse_and(self):
        left = self._parse_not()
        while self._peek() and self._peek().kind == "and":
            self._advance()
            right = self._parse_not()
            left = (lambda l=left, r=right: (lambda ev: l(ev) and r(ev)))()
        return left

    def _parse_not(self):
        if self._peek() and self._peek().kind == "not":
            self._advance()
            inner = self._parse_not()
            return lambda ev, inner=inner: not inner(ev)
        return self._parse_atom()

    def _parse_atom(self):
        tok = self._peek()
        if tok is None:
            raise ConditionError("Unexpected end of condition")

        if tok.kind == "lparen":
            self._advance()
            expr = self._parse_or()
            if not self._peek() or self._peek().kind != "rparen":
                raise ConditionError("Missing closing parenthesis")
            self._advance()
            return expr

        if tok.kind in ("one_of", "all_of"):
            self._advance()
            names = list(self.selections.keys())
            require_all = tok.kind == "all_of"
            return self._build_group_matcher(names, require_all)

        if tok.kind in ("one_of_pat", "all_of_pat"):
            self._advance()
            # value looks like "1 of selection_*" / "all of selection_*"
            pattern = tok.value.split()[-1]
            names = [n for n in self.selections if fnmatch.fnmatchcase(n, pattern)]
            if not names:
                raise ConditionError(f"No selections match pattern '{pattern}'")
            require_all = tok.kind == "all_of_pat"
            return self._build_group_matcher(names, require_all)

        if tok.kind == "ident":
            self._advance()
            name = tok.value
            if name not in self.selections:
                raise ConditionError(f"Condition references unknown selection '{name}'")
            selection = self.selections[name]
            return lambda ev, selection=selection: match_selection(selection, ev)

        raise ConditionError(f"Unexpected token in condition: {tok.value!r}")

    def _build_group_matcher(self, names: List[str], require_all: bool):
        sels = [self.selections[n] for n in names]

        def matcher(ev):
            results = [match_selection(s, ev) for s in sels]
            return all(results) if require_all else any(results)

        return matcher


class RuleEvaluator:
    """Compiles a Rule's condition once, then evaluates it against many events."""

    def __init__(self, rule: Rule):
        self.rule = rule
        self.selections = rule.selections
        tokens = _tokenize(rule.condition)
        self._matcher = _Parser(tokens, self.selections).parse()

    def evaluate(self, event: Dict[str, Any]) -> bool:
        return bool(self._matcher(event))


def compute_match_delta(old_rule: Rule, new_rule: Rule, events: List[Dict[str, Any]]) -> MatchDelta:
    """Run both rule versions against the same event corpus and diff results.

    Each event dict is expected to carry an '_id' key for reporting; if
    absent we fall back to its index.
    """
    delta = MatchDelta(total_events=len(events))

    try:
        old_eval = RuleEvaluator(old_rule)
        old_ok = True
    except ConditionError as e:
        delta.errors.append(f"old rule condition error: {e}")
        old_ok = False

    try:
        new_eval = RuleEvaluator(new_rule)
        new_ok = True
    except ConditionError as e:
        delta.errors.append(f"new rule condition error: {e}")
        new_ok = False

    for i, event in enumerate(events):
        eid = str(event.get("_id", i))

        old_match = False
        if old_ok:
            try:
                old_match = old_eval.evaluate(event)
            except Exception as e:  # noqa: BLE001 - surface any bad event/rule pairing
                delta.errors.append(f"event {eid} failed against OLD rule: {e}")

        new_match = False
        if new_ok:
            try:
                new_match = new_eval.evaluate(event)
            except Exception as e:  # noqa: BLE001
                delta.errors.append(f"event {eid} failed against NEW rule: {e}")

        if old_match:
            delta.matched_old.append(eid)
        if new_match:
            delta.matched_new.append(eid)

        if old_match and new_match:
            delta.still_matched.append(eid)
        elif old_match and not new_match:
            delta.no_longer_matched.append(eid)
        elif new_match and not old_match:
            delta.newly_matched.append(eid)

    return delta
