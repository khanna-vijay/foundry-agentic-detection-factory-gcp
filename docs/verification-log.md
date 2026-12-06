# 05 — Verification Log (facts & syntax checked against official sources)

> Checked **2026-12-05** against docs.cloud.google.com, GitHub (google/adk-python, google/agents-cli, hashicorp/terraform-provider-google) and genai.owasp.org. Status: ✅ confirmed · ✏️ corrected (docs updated) · ❔ unverifiable. Re-verify before implementation; preview features change.

## 1. Platform naming & SDKs
| Item | Status | Verified fact | Source |
|------|--------|---------------|--------|
| Naming | ✅ | Apr 22 2026 release note: "Vertex AI is now part of **Gemini Enterprise Agent Platform**"; "**Agent Engine is now Agent Runtime**" | docs.cloud.google.com/gemini-enterprise-agent-platform/release-notes |
| ADK version | ✏️ | `google-adk` **2.x** (v2.16.0, 2026-12-03) | github.com/google/adk-python/releases |
| LoopAgent exit | ✅ | `from google.adk.tools import exit_loop` → sets `actions.escalate=True`; loop stops on escalate or `max_iterations` | adk-python `tools/exit_loop_tool.py` |
| RemoteA2aAgent | ✅ | `google.adk.agents.remote_a2a_agent` (compat) / `google.adk.a2a.agent` (new); `pip install google-adk[a2a]` | adk-python |
| Toolsets | ✅ | `from google.adk.tools.spanner import SpannerToolset`; `from google.adk.tools.bigtable import BigtableToolset`; settings via `spanner_tool_settings=SpannerToolSettings(...)`; vector tool `spanner_vector_store_similarity_search` only when `vector_store_settings` set | adk-python `tools/spanner/` |
| Agents CLI | ✏️ | `agents-cli create <name> -d agent_runtime`, `agents-cli deploy`, **`agents-cli publish gemini --gemini-app-id <ID>`** | github.com/google/agents-cli |
| Agent Registry | ✏️ | GA Jun 2026 (v1). `agents` resource is **read-only (get/list/search)**; **no disable operation**. Remove by deleting the `Service` (manual) or the runtime deployment (auto). Block via IAM / Agent Gateway | docs.cloud.google.com/agent-registry |
| OTel GenAI semconv | ✏️ | Status **Development**; moved to `open-telemetry/semantic-conventions-genai`. `gen_ai.operation.name` ∈ {`invoke_agent`, `execute_tool`, `chat`, …}; `gen_ai.tool.name`, `gen_ai.usage.input_tokens/output_tokens`, `gen_ai.agent.id` | github.com/open-telemetry/semantic-conventions-genai |

## 2. Models & endpoints
| Item | Status | Verified fact |
|------|--------|---------------|
| `gemini-3.8-flash` | ✅ | GA; `global` endpoint supported |
| `gemini-3.1-pro-preview` | ✅ | **Preview** |
| `gemini-3.8-flash-cyber` | ✅ | GA **behind allowlist**; ML processing `us` only. Public builds must use the fallback |
| Data residency | ✏️ | `global` endpoint gives **no** residency guarantee; ML-processing residency `us`/`eu` only |

## 3. Spanner (Enterprise edition is sufficient)
| Item | Status | Verified fact |
|------|--------|---------------|
| Editions | ✏️ | Graph, vector (KNN/ANN), full-text and graph algorithms need **Enterprise** (not Enterprise Plus). Min 100 PU |
| Property graph DDL | ✅ | `REFERENCES Node (cols)`, column list optional; `Table AS Alias` mandatory when reused; edge tables sharing a label must expose **identical property sets/types** |
| Reserved word | ✏️ | `GROUPS` is reserved → `UserGroups` |
| GQL | ✅ | `-[e]->{1,3}` (group variable → `ARRAY_LENGTH(e)`), `ANY SHORTEST` (not combinable with `TRAIL`), `PATH_LENGTH`, `NODES`, `EDGES`, `ARRAY_TRANSFORM` |
| Return path | ✏️ | `RETURN TO_JSON(p)` |
| Graph algorithms | ✏️ | **Preview**; run only inside **`EXPORT DATA`** (to GCS or back to Spanner `format="CLOUD_SPANNER"`), `CALL PageRank(...) YIELD node, score`; also BetweennessCentrality, LabelPropagation, WeaklyConnectedComponents, ModularityClustering, ShortestPath. Role `roles/spanner.graphIntelligenceUser`; billed as Data Boost |
| Vector index | ✏️ | `CREATE VECTOR INDEX i ON t(emb) WHERE emb IS NOT NULL OPTIONS (distance_type='COSINE')` — leave `num_leaves` unset (auto); ANN needs distance fn as sole ORDER BY + LIMIT. For < 10k rows prefer exact `COSINE_DISTANCE` |
| Full-text | ✅ | `TOKENLIST AS (TOKENIZE_FULLTEXT(col)) HIDDEN` + `CREATE SEARCH INDEX` + `SEARCH()` |
| Change streams | ✏️ | Default retention **7 days** (1–30) |
| Fine-grained access | ✏️ | `roles/spanner.fineGrainedAccessUser` + database roles (not `databaseUser`) |
| FGAC column grants | ✅ | `GRANT SELECT(col1, col2) ON TABLE t TO ROLE r`; a column-scoped role cannot `SELECT *` (spanner/docs/fgac-privileges) |
| BigQuery → Spanner federation IAM | ✏️ | Caller needs `roles/bigquery.connectionUser` on the connection + Spanner read (or FGAC roles with a connection that sets a database role) + `roles/spanner.databaseReaderWithDataBoost`; Data Boost is set at connection creation. Cross-region allowed; `US` multi-region maps to `us-central1` for transfer billing (bigquery/docs/spanner-federated-queries) |

## 4. Bigtable
| Item | Status | Verified fact |
|------|--------|---------------|
| CMV stage | ✏️ | **GA (Apr 20 2026)**; Terraform `google_bigtable_materialized_view` (GA provider) |
| CMV grammar | ✏️ | `SELECT … FROM t GROUP BY …`; `_key` **not required** (GROUP BY columns become the row key); no `TIMESTAMP_BUCKET` → `TIMESTAMP_TRUNC(_timestamp, HOUR) AS _timestamp` over `UNPACK(SELECT … FROM t(with_history => TRUE))` |
| CMV aggregates | ✏️ | COUNT, SUM, MIN, MAX, AVG, ANY_VALUE, BIT_*, HLL_COUNT.INIT/MERGE/MERGE_PARTIAL. **No COUNT(DISTINCT)** → HLL |
| Casting | ✏️ | BYTES→INT64 must go via STRING: `CAST(CAST(cf['q'] AS STRING) AS INT64)` |
| Limits | ✅ | 50 CMVs/instance, 5/table; no view-on-view; immutable query |
| Async secondary index | ✏️ | CMV with **ORDER BY** (must include source `_key`), not GROUP BY |
| gcloud | ✅ | `gcloud bigtable materialized-views create V --instance=I --query="…"` |

## 5. BigQuery
| Item | Status | Verified fact |
|------|--------|---------------|
| AI.FORECAST | ✏️ | `AI.FORECAST(TABLE t, data_col=>, timestamp_col=>, model=>'TimesFM 2.5'|'TimesFM 3.0', id_cols=>, horizon=>, confidence_level=>, context_window=>)`. **No `covariates` arg**: multivariate (Preview, 3.0 only) uses `target_cols`, `past_covariate_cols`, `future_covariate_cols`. 3.0: Preview, horizon ≤ 1,024, context ≤ 2,048, **token pricing from 2026-12-01** |
| AI.DETECT_ANOMALIES | ✅ | `(TABLE hist [, TABLE target], data_col, timestamp_col, id_cols, anomaly_prob_threshold, target_last_n_points|target_start_timestamp)` → `is_anomaly, lower_bound, upper_bound, anomaly_probability` |
| AI.FORECAST context_window | ✏️ | TimesFM 2.5: allowed 64, 128, 256, 512, 1024, 2048, 4096, 8192, 15360 (default = smallest covering the input; ≤ 15,360 points used); 3.0: n × 32, n ∈ [2, 64], default 2,048. Older points beyond the window are ignored. Default model `TimesFM 2.5`, no launch-stage label shown for it (bigqueryml-syntax-ai-forecast) |
| AI.DETECT_ANOMALIES output | ✏️ | Returns `id_cols` + **`time_series_timestamp`, `time_series_data`**, `is_anomaly`, `lower_bound`, `upper_bound`, `anomaly_probability`, `ai_detect_anomalies_status` — input column names are not passed through. `model` ∈ {`TimesFM 2.5` (default), `TimesFM 3.0`}; min 3 points; "only the most recent 1,024 time points are evaluated" (bigqueryml-syntax-ai-detect-anomalies) |
| K-means | ✅ | `model_type='KMEANS', num_clusters, kmeans_init_method='KMEANS++', standardize_features`; outputs lowercase `centroid_id`, `nearest_centroids_distance`; `ML.DETECT_ANOMALIES(MODEL m, STRUCT(0.02 AS contamination), TABLE t)` |
| EXPORT DATA → Bigtable | ✅ | `format='CLOUD_BIGTABLE'`, `rowkey` column **required**; app profile single-cluster; **Enterprise/Enterprise Plus reservation** required |
| Continuous queries | ✏️ | Enterprise/Enterprise Plus **CONTINUOUS** reservation; sinks Pub/Sub, Bigtable, Spanner, BQ; **cannot read external (BigLake) tables**; aggregations/joins Preview. Budget the reservation |
| Row-level security & views | ✏️ | Row access policies are created on **tables**; data shown through logical or materialized views "is filtered according to the underlying source table's row-level access policies"; views cannot be referenced inside a policy. Which identity is evaluated through an *authorized* view is not stated → verify (docs.cloud.google.com/bigquery/docs/using-row-level-security-with-features) |
| K-means `distance_type` | ✅ | `DISTANCE_TYPE` = `'EUCLIDEAN'` or `'COSINE'`, default Euclidean. `ARRAY<FLOAT64>` feature support not stated on the syntax page → verify (docs.cloud.google.com/bigquery/docs/reference/standard-sql/bigqueryml-syntax-create-kmeans) |

## 6. Security, Translation, hosting
| Item | Status | Verified fact |
|------|--------|---------------|
| Model Armor languages | ✏️ | Prompt-injection/jailbreak filters **tested on 9 languages** (zh, en, fr, de, it, ja, ko, pt, es); others "may vary"; `enableMultiLanguageDetection` |
| Model Armor floor settings | ✏️ | Org/folder/project scope → **not** per-agent. Per-agent blocking = per-agent template / gateway / IAM |
| Model Armor Terraform | ✅ | `google_model_armor_template`, `google_model_armor_floorsetting` |
| IAM Conditions | ✏️ | **Tags only** (`resource.matchTag`), not labels |
| Translation LLM | ✅ | `general/translation-llm`; 900 req/min; glossary supported (contextual); **glossaries in `us-central1`**; `global` for Translation LLM **unverified** → use `us-central1` |
| Adaptive MT | ✏️ | 5–30,000 TSV/TMX pairs; quota page 900 req/min vs feature page "1 QPS" (conflict → design for 1 QPS) |
| Custom Translation LLM | ✅ | Public Preview |
| Contextual glossary | ✅ | Translation LLM + glossary needs `glossary_config.contextual_translation_enabled=true` (default false); response then returns only `glossaryTranslations`. Equivalent-term-set CSV: header row of language codes, blank cells allowed (translate/docs/advanced/glossary) |
| Adaptive MT limits | ✅ | ≥ 5 pairs; ≤ 10,000 (console) / 30,000 (API); **≤ 512 characters per pair (total)**; one target per request; "one QPS per project"; glossaries usable with adaptive translation (request field not confirmed) (translate/docs/advanced/adaptive-translation) |
| Custom TLLM model ID | ✅ | `models/translation-llm-custom/{model-id}` (translate/docs/advanced/translating-text-v3) |
| Translation regional endpoints | ✅ | `translate-eu.googleapis.com` / `translate-us.googleapis.com`: pre-trained NMT only; no custom models, no Preview features; data at rest + ML processing stay in EU/US (translate/docs/advanced/endpoints) |
| Model Armor regions | ✅ | Includes us-central1, asia-northeast1, europe-west3, southamerica-east1, multi-regions `us`/`eu`; **not** me-central2 (model-armor/locations) |
| Spanner regions (residency) | ✅ | Regional configs exist for me-central2, asia-northeast1, europe-west3, southamerica-east1, northamerica-south1 (Querétaro); **no** multi-region config includes a Middle East region; multi-region = Enterprise Plus; **geo-partitioning = Preview, Enterprise Plus** (spanner/docs/instance-configurations, /geo-partitioning) |
| MetricX-24 / COMET licences | ✅ | MetricX-24 hybrid (large/xl/xxl, `-v2p6`, bf16 variants), Apache-2.0, score 0–25 lower = better, ref + QE in one model (github.com/google-research/metricx). CometKiwi `wmt22-cometkiwi-da` = **CC BY-NC-SA 4.0** (Hugging Face model card) |
| App Engine | ✏️ | Latest GA runtime **`python314`** |
| IAP Terraform | ✏️ | `google_iap_brand`/`google_iap_client` **removed** in provider 8.0.0 → `google_iap_settings` + `google_iap_web_type_app_engine_iam_*` |
| Cloud Run IAP | ✏️ | Cloud Run supports IAP natively — App Engine is chosen for zero-ops versions/traffic-splitting and program fit, not because IAP requires it |
| Dataflow | ✏️ | Runs with private IPs (`--no_use_public_ips`) — not blocked by the external-IP org policy |
| Pub/Sub SMTs | ✏️ | One message in → one transformed (or filtered) message out; SMTs cannot split or aggregate messages; ≤ 5 per topic/subscription (pubsub/docs/smts/smts-overview) |
| Eventarc | ✏️ | Targets services/Workflows, not Cloud Run **jobs**; GCS trigger cannot filter by suffix → Eventarc → Workflows → job |
| Spanner FGAC IAM | ✅ | Principal needs `roles/spanner.fineGrainedAccessUser` **plus** `roles/spanner.databaseRoleUser` with condition `resource.type == "spanner.googleapis.com/DatabaseRole" && resource.name.endsWith("/ROLE")`; without the condition the principal can use all database roles (docs.cloud.google.com/spanner/docs/configure-fgac) |
| Cloud Run job roles | ✅ | `roles/run.jobsExecutorWithOverrides` = `run.jobs.run`, `run.jobs.runWithOverrides`, `run.executions.cancel` (**no** `run.executions.get` → add `run.viewer` to wait); `roles/run.invoker` includes `run.jobs.run` (docs.cloud.google.com/run/docs/reference/iam/roles) |
| Cloud Run jobs execution env | ✅ | Jobs (and worker pools) **always** use the second-generation (microVM) environment; gen1 is the gVisor-based one (docs.cloud.google.com/run/docs/about-execution-environments) |
| restricted.googleapis.com | ✅ | Needs a private Cloud DNS zone for `googleapis.com` (`A restricted.googleapis.com` → 199.36.153.4–7, `CNAME *.googleapis.com`) and routes via the default internet gateway; `34.126.0.0/18` recommended for directly connected services; don't mix private/restricted VIPs (docs.cloud.google.com/vpc/docs/configure-private-google-access) |

## 7. OWASP (for Overwatch)
**OWASP Top 10 for Agentic Applications 2026** (released 2025-12-09, genai.owasp.org): ASI01 Agent Goal Hijack · ASI02 Tool Misuse & Exploitation · ASI03 Identity & Privilege Abuse · ASI04 Agentic Supply Chain Vulnerabilities · ASI05 Unexpected Code Execution · ASI06 Memory & Context Poisoning · ASI07 Insecure Inter-Agent Communication · ASI08 Cascading Failures · ASI09 Human-Agent Trust Exploitation · ASI10 Rogue Agents.
**OWASP LLM Top 10 2025**: LLM01 Prompt Injection · LLM02 Sensitive Information Disclosure · LLM06 Excessive Agency · LLM10 Unbounded Consumption.
