-- Foundry ContentGraph schema (design Section 9.3). Apply with:
--   gcloud spanner databases ddl update foundry --instance=${SPANNER_INSTANCE} --project=${PROJECT_ID} --ddl-file=ddl.sql
-- Not applied by anything in this kit.

CREATE TABLE LogSource (
  source_id STRING(64) NOT NULL, vendor STRING(128), product STRING(128),
  format STRING(16),                     -- json | cef | kv | csv | text
  status STRING(16), sample_uri STRING(MAX), profile JSON,
  created_at TIMESTAMP OPTIONS (allow_commit_timestamp = true)
) PRIMARY KEY (source_id);

CREATE TABLE Parser (
  parser_id STRING(64) NOT NULL, source_id STRING(64) NOT NULL, version INT64 NOT NULL,
  spec JSON, coverage FLOAT64, type_validity FLOAT64, mutation_score FLOAT64,
  status STRING(20),                     -- TESTS_PASSED | NEEDS_WORK | BLOCKED | ACTIVE | REJECTED | RETIRED
  model STRING(64), attempts INT64, approved_by STRING(256),
  status_updated_at TIMESTAMP OPTIONS (allow_commit_timestamp = true),
  CONSTRAINT fk_parser_source FOREIGN KEY (source_id) REFERENCES LogSource (source_id)
) PRIMARY KEY (parser_id);

CREATE TABLE RawField (
  raw_field_id STRING(200) NOT NULL,     -- "{source_id}:{raw_name}"
  source_id STRING(64) NOT NULL, raw_name STRING(128) NOT NULL,
  type STRING(16), example STRING(256)
) PRIMARY KEY (raw_field_id);

CREATE TABLE CimField (
  cim_name STRING(128) NOT NULL, type STRING(16), description STRING(MAX),
  desc_embedding ARRAY<FLOAT32>(vector_length => 768)
) PRIMARY KEY (cim_name);

CREATE TABLE Detection (
  detection_id STRING(64) NOT NULL, title STRING(400), description STRING(MAX),
  sigma STRING(MAX), tdsl JSON, severity STRING(8),
  status STRING(20),                     -- TESTS_PASSED | NEEDS_WORK | BLOCKED | APPROVED | REJECTED | RETIRED
  origin STRING(16),                     -- seed | foundry
  attempts INT64, best_metrics JSON, approved_by STRING(256),
  status_updated_at TIMESTAMP OPTIONS (allow_commit_timestamp = true),
  desc_embedding ARRAY<FLOAT32>(vector_length => 768),
  title_tokens TOKENLIST AS (TOKENIZE_FULLTEXT(title)) HIDDEN,
  desc_tokens TOKENLIST AS (TOKENIZE_FULLTEXT(description)) HIDDEN
) PRIMARY KEY (detection_id);

CREATE TABLE Technique (
  technique_id STRING(16) NOT NULL,      -- T1110 | ASI02 …
  framework STRING(16),                  -- ATTACK | OWASP-ASI
  name STRING(200), tactic STRING(64)
) PRIMARY KEY (technique_id);

-- Edge tables, interleaved in their source node for locality
CREATE TABLE ParserExtracts (
  parser_id STRING(64) NOT NULL, raw_field_id STRING(200) NOT NULL,
  path STRING(256), type STRING(16)
) PRIMARY KEY (parser_id, raw_field_id), INTERLEAVE IN PARENT Parser ON DELETE CASCADE;

CREATE TABLE FieldMapping (
  raw_field_id STRING(200) NOT NULL, cim_name STRING(128) NOT NULL,
  confidence FLOAT64, method STRING(16), approved BOOL
) PRIMARY KEY (raw_field_id, cim_name), INTERLEAVE IN PARENT RawField ON DELETE CASCADE;

CREATE TABLE DetectionUsesField (detection_id STRING(64) NOT NULL, cim_name STRING(128) NOT NULL)
  PRIMARY KEY (detection_id, cim_name), INTERLEAVE IN PARENT Detection ON DELETE CASCADE;
CREATE TABLE DetectionScope (detection_id STRING(64) NOT NULL, source_id STRING(64) NOT NULL)
  PRIMARY KEY (detection_id, source_id), INTERLEAVE IN PARENT Detection ON DELETE CASCADE;
CREATE TABLE DetectionTechnique (detection_id STRING(64) NOT NULL, technique_id STRING(16) NOT NULL)
  PRIMARY KEY (detection_id, technique_id), INTERLEAVE IN PARENT Detection ON DELETE CASCADE;
CREATE TABLE NearDuplicate (
  detection_id STRING(64) NOT NULL, other_id STRING(64) NOT NULL,
  distance FLOAT64, field_jaccard FLOAT64, decision STRING(16)
) PRIMARY KEY (detection_id, other_id), INTERLEAVE IN PARENT Detection ON DELETE CASCADE;
-- Relational tables (not graph elements)
CREATE TABLE Attempt (
  artefact_id STRING(64) NOT NULL, attempt INT64 NOT NULL, kind STRING(16),   -- parser | detection
  draft JSON, metrics JSON, critic_hints JSON, model STRING(64), prompt_version STRING(32),
  created_at TIMESTAMP OPTIONS (allow_commit_timestamp = true)
) PRIMARY KEY (artefact_id, attempt);

CREATE TABLE DetectionText (
  detection_id STRING(64) NOT NULL, language STRING(8) NOT NULL,
  title STRING(400), description STRING(MAX), glossary_ok BOOL,
  updated_at TIMESTAMP OPTIONS (allow_commit_timestamp = true)
) PRIMARY KEY (detection_id, language), INTERLEAVE IN PARENT Detection ON DELETE CASCADE;

CREATE TABLE DriftEvent (
  source_id STRING(64) NOT NULL, detected_at TIMESTAMP NOT NULL OPTIONS (allow_commit_timestamp = true),
  parser_id STRING(64), coverage_before FLOAT64, coverage_after FLOAT64,
  dropped_fields JSON, impacted JSON, status STRING(16)
) PRIMARY KEY (source_id, detected_at DESC);

CREATE SEARCH INDEX DetectionSearch ON Detection(title_tokens, desc_tokens);
-- Vector index kept for scale-out; the POC uses exact KNN
CREATE VECTOR INDEX DetectionVec ON Detection(desc_embedding)
  WHERE desc_embedding IS NOT NULL
  OPTIONS (distance_type = 'COSINE');

ALTER DATABASE foundry SET OPTIONS (version_retention_period = '7d');   -- PITR

CREATE PROPERTY GRAPH ContentGraph
  NODE TABLES (LogSource, Parser, RawField, CimField, Detection, Technique)
  EDGE TABLES (
    Parser AS SourceHasParser
      SOURCE KEY (source_id) REFERENCES LogSource (source_id)
      DESTINATION KEY (parser_id) REFERENCES Parser (parser_id)
      LABEL HAS_PARSER NO PROPERTIES,
    ParserExtracts
      SOURCE KEY (parser_id) REFERENCES Parser (parser_id)
      DESTINATION KEY (raw_field_id) REFERENCES RawField (raw_field_id)
      LABEL EXTRACTS,
    FieldMapping
      SOURCE KEY (raw_field_id) REFERENCES RawField (raw_field_id)
      DESTINATION KEY (cim_name) REFERENCES CimField (cim_name)
      LABEL MAPS_TO,
    DetectionUsesField
      SOURCE KEY (detection_id) REFERENCES Detection (detection_id)
      DESTINATION KEY (cim_name) REFERENCES CimField (cim_name)
      LABEL USES_FIELD,
    DetectionScope
      SOURCE KEY (detection_id) REFERENCES Detection (detection_id)
      DESTINATION KEY (source_id) REFERENCES LogSource (source_id)
      LABEL APPLIES_TO,
    DetectionTechnique
      SOURCE KEY (detection_id) REFERENCES Detection (detection_id)
      DESTINATION KEY (technique_id) REFERENCES Technique (technique_id)
      LABEL DETECTS,
    NearDuplicate
      SOURCE KEY (detection_id) REFERENCES Detection (detection_id)
      DESTINATION KEY (other_id) REFERENCES Detection (detection_id)
      LABEL NEAR_DUPLICATE
  );

CREATE ROLE console_reader;
GRANT SELECT ON TABLE LogSource, Parser, RawField, CimField, Detection, Technique,
      ParserExtracts, FieldMapping, DetectionUsesField, DetectionScope,
      DetectionTechnique, NearDuplicate, Attempt, DetectionText, DriftEvent
      TO ROLE console_reader;
CREATE ROLE agent_writer;
GRANT SELECT, INSERT, UPDATE ON TABLE Parser, RawField, Detection, ParserExtracts,
      FieldMapping, DetectionUsesField, DetectionScope, DetectionTechnique,
      NearDuplicate, Attempt TO ROLE agent_writer;
GRANT SELECT ON TABLE LogSource, CimField, Technique, DriftEvent TO ROLE agent_writer;
CREATE ROLE profiler_writer;
GRANT SELECT, INSERT, UPDATE ON TABLE LogSource TO ROLE profiler_writer;
CREATE ROLE watchdog_writer;
GRANT SELECT ON TABLE LogSource, Parser, ParserExtracts, RawField TO ROLE watchdog_writer;
GRANT INSERT ON TABLE DriftEvent TO ROLE watchdog_writer;
CREATE ROLE translate_writer;
GRANT SELECT(detection_id, title, description, status) ON TABLE Detection TO ROLE translate_writer;
GRANT SELECT, INSERT, UPDATE ON TABLE DetectionText TO ROLE translate_writer;
