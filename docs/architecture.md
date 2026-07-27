# Architecture

## Pipeline overview

Every entry point (`diff`, `history`, `demo`) ultimately calls
`analyzer.analyze_pair(old_rule, new_rule, old_ref, new_ref, events)`, which
runs four stages in sequence:

1. `diff_engine.diff_rules()` — structural diff
2. `simulator.compute_match_delta()` — behavioral diff (only if events supplied)
3. `scorer.score_drift()` — combine both into a score + severity
4. Caller wraps the result into a `DriftResult` and hands it to `report.py`

### Why two diff mechanisms instead of one

A text/YAML diff answers "what changed in the file." It cannot answer "does
this rule still catch the same attacks." Two rules can differ by one
character (`-enc` → `-enc `, or `and` → `or`) with a massive behavioral
delta, or differ by many lines (reformatting, added comments, reordered
selections) with *zero* behavioral delta. Treating both as the same kind of
"change" is how drift hides in code review — a five-line diff looks
low-risk; a `git blame`-friendly refactor commit looks routine. Running both
rule versions against the same event corpus sidesteps this entirely: it
measures outcomes, not diffs of whatever textual notation the rule happens
to be written in.

### The condition evaluator (`simulator.py`)

The Sigma `condition` field is a small boolean expression language over
named selections. We tokenize it with a regex-based lexer
(`_TOKEN_RE`) and parse it with a straightforward recursive-descent parser
producing a tree of Python closures (`_Parser`). Precedence, low to high:
`or`, `and`, `not`, atom. Atoms are: a parenthesized sub-expression, a bare
selection name, or one of the four quantifier forms (`1 of X`, `all of X`,
`1 of them`, `all of them`, and wildcard variants `1 of prefix*`).

Each selection is itself a small matcher: a dict of `field[|modifier]: value`
pairs, ANDed together, where `value` may be a scalar or a list (ORed). A list
of such dicts is itself ORed (this is how Sigma expresses "any of these
alternative field-sets match"). Field modifiers (`contains`, `startswith`,
`endswith`, `re`, `base64`, `all`, `cased`) are resolved per the Sigma spec's
semantics for the common case; see the README's "limits" section for what's
intentionally out of scope (aggregations, correlations, field-to-field refs).

Compiling the condition once per rule (`RuleEvaluator.__init__`) and reusing
it across the whole event corpus keeps the simulation fast even for large
corpora — the tokenizer/parser cost is paid once, not once per event.

### Semantic diff (`diff_engine.py`)

Dict-shaped fields (`logsource`, `detection`) are walked key-by-key,
recursing into nested dicts. Lists are treated as **sets**, not sequences —
Sigma list values are OR-groups / value sets where order carries no meaning,
so `[a, b]` → `[b, a]` should never register as drift, but `[a, b]` → `[a, b, c]`
should register exactly one `added` change for `c`. This is why `_diff_list`
hashes each element (recursively, so lists-of-dicts work too) and compares
sets rather than doing a positional diff.

### Scoring (`scorer.py`)

The score is a weighted sum, capped at 100, with weights exposed via
`ScoringWeights` so a team can retune emphasis (e.g. weight condition changes
higher if your shop has been burned by condition-logic bugs specifically).
The load-bearing design decision: **coverage loss is weighted more than
anything else**, because a rule silently going blind is the single worst
outcome a "detection update" can produce, and it's exactly the class of bug a
line-level diff is worst at catching (a one-word change with total behavioral
impact). Evaluation errors during simulation (e.g. a condition referencing an
unknown selection) also contribute to the score rather than silently
returning "no match," since a broken rule that never fires is itself a form
of critical drift.

### Git history walking (`git_source.py`, `analyzer.analyze_history`)

We shell out to the `git` binary (`git log --follow`, `git show
<commit>:<path>`) rather than depending on GitPython, to keep the dependency
surface at just `PyYAML`. `analyze_history` walks the commit list produced
by `list_commits_for_file` (oldest-first) and diffs each consecutive pair,
so a rule with 10 historical revisions produces 9 `DriftResult`s — one per
transition — giving a full timeline rather than a single before/after
snapshot.

### Reports (`report.py`)

The HTML report is a single self-contained file: no CDN/script includes, no
external CSS. This is deliberate — these reports often get attached to a
ticket or dropped into an air-gapped SOC environment, and an HTML file that
silently fails to render because a CDN was blocked is worse than useless.
The JSON report mirrors `DriftResult.to_dict()` directly, making it easy to
feed into a SOAR playbook, a CI annotation step, or a longitudinal drift
database.
