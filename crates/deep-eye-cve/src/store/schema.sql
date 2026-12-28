PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;
PRAGMA synchronous = NORMAL;

CREATE TABLE IF NOT EXISTS schema_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);

-- Static registry of sources; also records license/attribution obligations.
CREATE TABLE IF NOT EXISTS source (
  source_id       TEXT PRIMARY KEY,            -- 'nvd', 'kev', 'epss', 'cve5', 'osv', 'ghsa'
  home_url        TEXT NOT NULL,
  license         TEXT NOT NULL,
  license_url     TEXT,
  attribution     TEXT,
  enabled         INTEGER NOT NULL DEFAULT 0,
  min_interval_s  INTEGER NOT NULL DEFAULT 3600,
  terms_url       TEXT
);

-- One run per source fetch. source_version is the upstream cursor/checksum.
CREATE TABLE IF NOT EXISTS ingest_run (
  run_id          INTEGER PRIMARY KEY,
  source_id       TEXT NOT NULL REFERENCES source(source_id),
  started_at      TEXT NOT NULL,
  finished_at     TEXT,
  source_version  TEXT,
  http_etag       TEXT,
  http_last_modified TEXT,
  status          TEXT NOT NULL CHECK (status IN ('running','ok','partial','failed')),
  records_in      INTEGER NOT NULL DEFAULT 0,
  records_upserted INTEGER NOT NULL DEFAULT 0,
  records_rejected INTEGER NOT NULL DEFAULT 0,
  error           TEXT
);

-- Immutable raw payload for reproducibility / audit. Never queried in hot path.
CREATE TABLE IF NOT EXISTS raw_record (
  raw_id     INTEGER PRIMARY KEY,
  source_id  TEXT NOT NULL REFERENCES source(source_id),
  source_key TEXT NOT NULL,
  run_id     INTEGER NOT NULL REFERENCES ingest_run(run_id),
  fetched_at TEXT NOT NULL,
  url        TEXT,
  sha256     TEXT NOT NULL,
  content    BLOB NOT NULL,
  UNIQUE (source_id, source_key, sha256)
);

-- Canonical CVE row. One per CVE.
CREATE TABLE IF NOT EXISTS cve (
  cve_id          TEXT PRIMARY KEY
                  CHECK (cve_id GLOB 'CVE-[0-9][0-9][0-9][0-9]-[0-9]*'),
  state           TEXT NOT NULL DEFAULT 'PUBLISHED'
                  CHECK (state IN ('PUBLISHED','REJECTED','DISPUTED','RESERVED')),
  description     TEXT,
  published_at    TEXT,
  modified_at     TEXT,
  cna             TEXT,
  assigner_org    TEXT,
  -- metric columns; keep vector so it is re-derivable
  cvss_v31_score  REAL,
  cvss_v31_vector TEXT,
  cvss_v40_score  REAL,
  cvss_v40_vector TEXT,
  cvss_source     TEXT,
  severity        TEXT,
  cwe_ids         TEXT,
  kev             INTEGER NOT NULL DEFAULT 0,
  kev_date_added  TEXT,
  kev_ransomware  TEXT,
  epss            REAL,
  epss_percentile REAL,
  epss_date       TEXT,
  epss_model      TEXT,
  exploit_known   INTEGER NOT NULL DEFAULT 0,
  content_hash    TEXT NOT NULL,
  updated_at      TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_cve_cvss   ON cve(cvss_v31_score DESC);
CREATE INDEX IF NOT EXISTS idx_cve_epss   ON cve(epss DESC);
CREATE INDEX IF NOT EXISTS idx_cve_kev    ON cve(kev) WHERE kev = 1;
CREATE INDEX IF NOT EXISTS idx_cve_mod    ON cve(modified_at);

-- Per-source contribution to a CVE: dedup + provenance at record level.
CREATE TABLE IF NOT EXISTS cve_source (
  cve_id           TEXT NOT NULL REFERENCES cve(cve_id) ON DELETE CASCADE,
  source_id        TEXT NOT NULL REFERENCES source(source_id),
  source_record_id TEXT NOT NULL,
  record_hash      TEXT NOT NULL,
  source_modified  TEXT,
  PRIMARY KEY (cve_id, source_id, source_record_id)
);

-- Normalized product identity for CPE and OSV matching.
CREATE TABLE IF NOT EXISTS product (
  product_id INTEGER PRIMARY KEY,
  vendor     TEXT NOT NULL,
  product    TEXT NOT NULL,
  canonical  TEXT NOT NULL UNIQUE,
  cpe_prefix TEXT
);

CREATE TABLE IF NOT EXISTS affected (
  affected_id        INTEGER PRIMARY KEY,
  cve_id             TEXT NOT NULL REFERENCES cve(cve_id) ON DELETE CASCADE,
  product_id         INTEGER REFERENCES product(product_id),
  source_id          TEXT NOT NULL,
  ecosystem          TEXT,
  package            TEXT,
  version_start_incl TEXT,
  version_start_excl TEXT,
  version_end_incl   TEXT,
  version_end_excl   TEXT,
  range_expr         TEXT,
  vulnerable         INTEGER NOT NULL DEFAULT 1,
  UNIQUE (cve_id, source_id, ecosystem, package, range_expr)
);
CREATE INDEX IF NOT EXISTS idx_aff_product ON affected(product_id);
CREATE INDEX IF NOT EXISTS idx_aff_pkg     ON affected(ecosystem, package);

CREATE TABLE IF NOT EXISTS cwe     (cwe_id TEXT PRIMARY KEY, name TEXT, parent_id TEXT);
CREATE TABLE IF NOT EXISTS cve_cwe (
  cve_id TEXT NOT NULL REFERENCES cve(cve_id) ON DELETE CASCADE,
  cwe_id TEXT NOT NULL,
  PRIMARY KEY (cve_id, cwe_id)
);

CREATE TABLE IF NOT EXISTS reference (
  ref_id INTEGER PRIMARY KEY,
  cve_id TEXT NOT NULL REFERENCES cve(cve_id) ON DELETE CASCADE,
  url    TEXT NOT NULL,
  tags   TEXT,
  UNIQUE (cve_id, url)
);

-- Exploit metadata only: no payload/body column is stored.
CREATE TABLE IF NOT EXISTS exploit (
  exploit_id  INTEGER PRIMARY KEY,
  cve_id      TEXT NOT NULL REFERENCES cve(cve_id) ON DELETE CASCADE,
  kind        TEXT NOT NULL CHECK (kind IN ('exploitdb','metasploit','github_poc','nuclei','other')),
  external_id TEXT NOT NULL,
  url         TEXT NOT NULL,
  title       TEXT,
  platform    TEXT,
  published_at TEXT,
  verified    INTEGER NOT NULL DEFAULT 0,
  UNIQUE (kind, external_id)
);

CREATE TABLE IF NOT EXISTS epss_history (
  cve_id        TEXT NOT NULL,
  as_of         TEXT NOT NULL,
  epss          REAL NOT NULL,
  percentile    REAL NOT NULL,
  model_version TEXT NOT NULL,
  PRIMARY KEY (cve_id, as_of)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_epss_as_of ON epss_history(as_of);

-- Rejected input never silently dropped.
CREATE TABLE IF NOT EXISTS quarantine (
  q_id       INTEGER PRIMARY KEY,
  run_id     INTEGER REFERENCES ingest_run(run_id),
  source_id  TEXT,
  source_key TEXT,
  reason     TEXT NOT NULL,
  detail     TEXT,
  sha256     TEXT,
  created_at TEXT NOT NULL
);

-- Searchable projection, rebuilt by the pipeline (ordinary table).
CREATE TABLE IF NOT EXISTS cve_search (
  rowid       INTEGER PRIMARY KEY,
  cve_id      TEXT NOT NULL UNIQUE,
  description TEXT,
  products    TEXT,
  cwe_text    TEXT,
  refs        TEXT
);

CREATE VIRTUAL TABLE IF NOT EXISTS cve_fts USING fts5(
  description, products, cwe_text, refs,
  content = 'cve_search', content_rowid = 'rowid',
  tokenize = "unicode61 remove_diacritics 2"
);

CREATE TRIGGER IF NOT EXISTS cve_search_ai AFTER INSERT ON cve_search BEGIN
  INSERT INTO cve_fts(rowid, description, products, cwe_text, refs)
  VALUES (new.rowid, new.description, new.products, new.cwe_text, new.refs);
END;
CREATE TRIGGER IF NOT EXISTS cve_search_ad AFTER DELETE ON cve_search BEGIN
  INSERT INTO cve_fts(cve_fts, rowid, description, products, cwe_text, refs)
  VALUES ('delete', old.rowid, old.description, old.products, old.cwe_text, old.refs);
END;
CREATE TRIGGER IF NOT EXISTS cve_search_au AFTER UPDATE ON cve_search BEGIN
  INSERT INTO cve_fts(cve_fts, rowid, description, products, cwe_text, refs)
  VALUES ('delete', old.rowid, old.description, old.products, old.cwe_text, old.refs);
  INSERT INTO cve_fts(rowid, description, products, cwe_text, refs)
  VALUES (new.rowid, new.description, new.products, new.cwe_text, new.refs);
END;

-- Optional semantic layer; no pickle. f32 little-endian, model+dim recorded.
CREATE TABLE IF NOT EXISTS embedding (
  cve_id TEXT NOT NULL,
  model  TEXT NOT NULL,
  dim    INTEGER NOT NULL,
  vec    BLOB NOT NULL,
  PRIMARY KEY (cve_id, model)
);
