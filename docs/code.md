# Foundry: offline reference kit

Reference code for the *Foundry* design (`docs/solution-design.md`):
an agentic parser and detection factory where **models draft and code decides**, with lineage
from log source to technique.

This kit implements the deterministic core: synthetic sources, the spec-only parser
interpreter, every sandbox gate, Sigma evaluation with tests derived from the rule by code,
mutation testing, de-duplication, the ContentGraph lineage queries and the drift watchdog.
The three LLM agents sit behind interfaces with deterministic fakes, so everything runs
offline, in seconds, with no cloud account.

## Quick start

```bash
cd foundry-agentic-detection-factory-gcp
uv sync                      # Python 3.12, installs pyyaml + pytest + ruff into .venv
uv run pytest                # full suite, offline
uv run ruff check .
uv run foundry demo          # onboard all sources, lineage, drift + repair
```

Other commands:

```bash
uv run foundry sources
uv run foundry onboard src-aicode-01 --approve   # parser loop, detection loops, gate reports, E1 F1
uv run foundry impact src-fw-03 src_ip           # "the vendor renamed src_ip: which detections break?"
uv run foundry drift                             # watchdog on the v2 firewall sample, impact, repair
uv run foundry --lines 400 onboard src-vpn-02    # smaller sample for a quick look
```

`make test`, `make lint` and `make demo` wrap the same commands.

What the demo shows:

- `src-vpn-02`: the first parser draft misses the `disconnected ... duration=` shape. Coverage on
  held-out lines is about 0.47, so the gate fails. The Critic sees failing *development* lines
  only, and attempt 2 passes.
- `src-aicode-01`: detection `D-aicode-01-asi02` alerts on about 5% of the benign gate corpus
  (the assistant's own sandboxed test runner). From the benign *feedback* split, the Critic
  proposes an exclusion anchored on `process.working_directory` under `/workspace/.sandbox/`.
  Attempt 2 scores 0 of 2,000, and positives and near-misses still behave.
- `src-fw-03`: the v2 sample renames `src_ip` to `source.address` on 40% of the fleet. Coverage
  drops from 100% to 61%, and Q1 returns the three approved firewall detections (T1046, T1071,
  T1110). The repair loop then produces parser v2, which coalesces both names into `source.ip`,
  and re-tests every impacted detection.

## Layout

```text
foundry-agentic-detection-factory-gcp/
  foundry/
    config.py              gate thresholds and limits (Section 10.3, 8.4)
    cim.py                 CIM catalogue slice, value types, raw->CIM type compatibility
    stats.py               Wilson interval, F1 counts, source-level (cluster) bootstrap
    profiler.py            format sniffing and profile (Section 8.2)
    feedback.py            feedback-example selector + GateGuard ("gate data never reaches a model")
    lineage.py             in-memory ContentGraph and Q1-Q4, Q6 (Section 9.3-9.4)
    dedup.py               near-duplicate rule, TF-IDF stand-in, threshold tuning (Section 10.6)
    watchdog.py            drift detection and impact (Section 8.6)
    cli.py                 `foundry` command
    datagen/
      sources.py           5 synthetic sources, seeded attacks, benign gate/feedback corpora, labels
      splits.py            stratified 80/20 split and stratified sampling by token shape
      deid.py              shape-preserving de-identification (IPv4 keeps its /24, email local parts)
      neardup.py           de-dup tuning set (15+50) and evaluation set (30+100)
    sandbox/
      re2compat.py         RE2 compilation (google-re2 if installed, else a checked `re` subset)
      grok.py, jsonpath.py grok library and the JSONPath subset
      spec_runner.py       ParserSpec interpreter (regex, grok, json, kv, csv) and CIM projection
      parser_checks.py     parser gates: validity, coverage, types, CIM compat, catch-all, tests, mutation
      sigma_eval.py        Sigma subset parser and evaluator
      event_gen.py         DNF, positive and near-miss events derived from the condition
      detection_checks.py  detection gates: validity, field availability, positives, near-misses,
                           benign rate (+ Wilson upper, alerts/day), parity hook, mutation
      mutate.py            mutation operators for specs and Sigma
      gates.py             PASS / NEEDS_WORK / FAIL, status rules, best-attempt ordering
    agents/
      base.py              contexts and Parser / Detection / Critic interfaces
      fakes.py             deterministic agents backed by content/
      genai_agents.py      optional google-genai agents (FOUNDRY_USE_GEMINI=1 only)
      pipeline.py          author -> sandbox -> pass -> critic loops, record_result, onboard, repair
      prompts/             parser, detection and critic instructions
    eval/
      field_f1.py          E1 field-level micro F1 with source bootstrap CI
      baseline.py          model-free baseline (JSON flatten, KV split)
    content/
      parsers/*.json       reference ParserSpecs (+ drafts/ first attempts, *.v2.json repair)
      detections/*.yml     Sigma rules the fake Detection Agent drafts
      techniques.yaml      technique catalogue slice and per-source candidates
  spanner/
    ddl.sql                ContentGraph schema, roles, search and vector indexes (Section 9.3)
    queries/               Q1-Q4, Q6 as GQL; Q5 (exact KNN) and Q7 (full-text) as SQL
  tests/                   pytest suite
```

## Module to design section map

| Design section | Module(s) |
|---|---|
| 6.1 principles 1-4 (code decides, label-free gates, gate data never reaches a model, tests the author didn't write) | `sandbox/*`, `feedback.py`, `agents/pipeline.py` |
| 8.2 profiler (sniff, split, de-identify, profile) | `profiler.py`, `datagen/splits.py`, `datagen/deid.py` |
| 8.3 agent pipeline and ADK sketch | `agents/pipeline.py` (`ModelGateway`, `parser_loop`, `detection_loop`, `onboard`) |
| 8.4 sandbox modules and ReDoS guards | `sandbox/spec_runner.py`, `re2compat.py`, `parser_checks.py`, `event_gen.py`, `sigma_eval.py`, `mutate.py` |
| 8.5 parser spec language | `sandbox/spec_runner.py`, `content/parsers/` |
| 8.6 drift watchdog and repair | `watchdog.py`, `agents/pipeline.py::repair` |
| 9.2 / 9.7 synthetic sources and mock data | `datagen/sources.py`, `datagen/neardup.py` |
| 9.3 Spanner schema | `spanner/ddl.sql`, mirrored by `lineage.py` |
| 9.4 signature queries Q1-Q7 | `spanner/queries/`, `lineage.py` (`q1_impact` ... `q6_chokepoints`), `dedup.py` (Q5 stand-in) |
| 10.3 gates and status rules | `config.py`, `sandbox/gates.py` |
| 10.4 test generation and mutation testing | `sandbox/event_gen.py`, `sandbox/mutate.py`, `parser_checks.py::mutation_score` |
| 10.5 Critic | `agents/fakes.py::FakeCritic`, `agents/prompts/critic.md` |
| 10.6 de-duplication | `dedup.py`, `datagen/neardup.py` |
| 10.7 CIM mapping checks | `parser_checks.py::cim_problems`, `cim.py` |
| 10.8 E1 statistics and baseline | `eval/field_f1.py`, `eval/baseline.py`, `stats.py` |

## Offline vs needs Google Cloud

| Runs offline here | Needs Google Cloud (not in this kit) |
|---|---|
| Synthetic sources, splits, de-identification (DLP stand-in) | Sensitive Data Protection and Model Armor screening |
| Spec interpreter, all parser and detection gates, mutation testing | `fd-sandbox` Cloud Run job with no-egress VPC, DNS policy |
| Sigma evaluator (pure Python; values compared, never spliced into SQL) | Waypoint's DuckDB evaluator and target-format transpiler (parity gate is a hook: `target_eval=`) |
| Author/critic loops with deterministic agents | Agent Runtime + ADK `LoopAgent`, Gemini models |
| In-memory ContentGraph and Q1-Q4, Q6 | Spanner Graph (`spanner/ddl.sql`, `spanner/queries/`) |
| TF-IDF near-duplicate stand-in with tuned threshold | 768-d text embeddings + exact KNN (Q5) |
| Drift watchdog logic and repair loop | Cloud Scheduler, Pub/Sub `fd-drift`, Workflows `fd-repair`, BigQuery `coverage_daily` |
| - | Console (App Engine + IAP), translation worker, `foundry_chat`, Terraform |

The optional Gemini agents (`agents/genai_agents.py`) are used only when
`FOUNDRY_USE_GEMINI=1` and `GOOGLE_CLOUD_PROJECT=${PROJECT_ID}` are set (see `.env.example`)
and `google-genai` is installed (`uv sync --extra gemini`). Tests never import them. Their
payloads go through the same `ModelGateway` guard as the fakes.

## Implementation notes

- **Gate data isolation.** Every bundle line carries its split. Parser gates refuse lines in the
  wrong role. Feedback examples come only from `dev` and `benign_feedback`, and
  `select_feedback_examples` raises `GateDataLeak` if a held-out or benign-gate example is
  offered. `ModelGateway` checks each serialized agent payload against the gate lines before
  sending it.
- **RE2.** Without `google-re2` (`uv sync --extra re2`), patterns are checked for every construct
  RE2 rejects (backreferences, lookaround, atomic groups, possessive quantifiers,
  conditionals) and then compiled with `re`. The 2 KB pattern and 64-group caps apply either
  way. The per-line 5 ms budget and per-task timeouts belong to the Cloud Run job and are not
  enforced here.
- **Tests derived from the rule.** `event_gen.py` puts the condition into DNF. Positives are
  built on real development events. Each near-miss flips exactly one literal; near-misses
  that still satisfy another conjunct are dropped. Mutants that behave identically on every
  test and benign event count as equivalent.
- **Benign gate.** The kit reports the alert count, the Wilson 95% upper bound and the projected
  alerts per day at the source's stated volume (Section 10.3). The point rate is gated at
  ≤ 0.25% to pass and ≤ 1% for NEEDS_WORK.
- **De-dup.** The design's 0.08 distance applies to 768-d embeddings. TF-IDF distances are not
  comparable, so the threshold is tuned on the tuning set (the middle of the best-F1
  plateau), frozen, and evaluated on the separate evaluation set.
- **F1.** The fake Parser Agent returns reference specs, so spec F1 is 1.0 by construction. Treat
  it as a check that the harness works, not as a result. The baseline column shows where
  structure is ambiguous: syslog, mixed syslog+JSON and headerless CSV.
- **Scale.** 5 sources rather than 25 and 7 seed detections. Defaults follow the design: 2,000
  sample lines, a 1,600/400 split and a 2,000/1,000 benign gate/feedback split. Tests use
  smaller bundles.
