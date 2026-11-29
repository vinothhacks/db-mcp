# db-mcp

![A database schema passes through SQL checks, producing bounded rows and an audit record.](docs/assets/banner.png)

[![CI on main](https://github.com/vinothhacks/db-mcp/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/vinothhacks/db-mcp/actions/workflows/ci.yml)
[![License MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-MIT)
[![GitHub Release v0.3.0](https://img.shields.io/badge/GitHub%20Release-v0.3.0-5369b1.svg)](https://github.com/vinothhacks/db-mcp/releases/tag/v0.3.0)

db-mcp is a self-hosted Rust MCP server for schema, lineage, ontology, and bounded database queries. It serves local agents over stdio and supports Streamable HTTP for self-hosted clients.

## Problem

An agent investigating a database needs to know how objects depend on each other and which queries are allowed. An unrestricted connection can expose sensitive columns or change shared state.

## Solution

Expose catalog and lineage tools alongside bounded SQL. Policy and the SQL validator govern execution, the adapter labels live or simulated results, and structured audit records track outcomes.

## Key features

| Capability | What the agent gets |
|---|---|
| Schema exploration | `list_connections`, `search_objects`, `describe_object` with pagination and detail levels |
| Lineage and call graphs | `trace_table_dependencies` (FK graph, dependent views/triggers/procedures, shortest join path, Mermaid) and `get_procedure_call_graph` (callers/callees, cycles, table read/write touchpoints, Mermaid) |
| Bounded SQL | `execute_query`, `explain_query` with timeouts, row and byte limits, parameter binding, multi-statement and mutating-CTE guards, sensitive-column redaction |
| Declarative tools | `run_named_tool` for curated parameterized SQL defined in config (zero string interpolation) |
| Database intelligence | `database_health`, `analyze_workload`, `recommend_indexes` (heuristic candidates validated by HypoPG, MySQL `EXPLAIN` or SQL Server missing-index DMVs and estimated plans; advisory DDL only) |
| Governed changes | `propose_change`, `get_change`, `apply_change` with SHA-256 approval binding, separation of duties, replay prevention and schema-drift checks |
| Schema snapshots | `capture_schema`, `diff_schema` with deterministic `snapshot_<hash>` versions |
| Governed ontology (v0.2) | `ontology_status`, `discover_ontology`, `search_terms`, `describe_term`, `trace_semantic_relationships`, `propose_semantic_definition`, `plan_semantic_query`, `ask_semantic_question`: certified business terms, metrics and relationships, and natural-language questions compiled into validated SQL only from human-certified definitions |
| Audit | Structured JSONL + SQLite audit trail for every tool call, denial and admin action, with literal-free SQL fingerprints and secret redaction |

## Architecture

[![The schema catalog exposes lineage to MCP tools. SQL and policy checks gate the executor before live or simulated routing, with a separate audit record.](docs/assets/architecture.png)](docs/assets/architecture.svg)

MCP and HTTP requests reach registered tools. The catalog serves object and lineage queries; the executor enforces row, byte and time limits around adapter calls. Ontology and governed changes have separate approval paths.

[Architecture and Mermaid diagram](docs/architecture.md)

## Workflow

[![Initialize MCP against read-only in-memory SQLite, call execute_query with SELECT 1 AS ready, and inspect status ok and rows [[1]].](docs/assets/workflow.png)](docs/assets/workflow.svg)

1. Define a connection and its operating mode.
2. Initialize the MCP session and identify the connection.
3. Call a schema or query tool. SQL requests pass through the relevant policy and execution limits.
4. Inspect the structured result and use the audit trail when reviewing the action.

[Worked example](docs/examples.md)

## Installation

### Install and verify the binary

#### Option A: GitHub release archive

Download the archive for your platform and its matching `.sha256` file from the same
[GitHub release](https://github.com/vinothhacks/db-mcp/releases). Compare the archive digest
using `sha256sum`, `shasum -a 256`, or PowerShell’s `Get-FileHash -Algorithm SHA256`
before extracting. Use the bundled example configuration to confirm local configuration parsing.
For the Academy first-use check, follow the [Windows x64 SQLite guide](docs/ACADEMY-FIRST-USE.md).

#### Option B: cargo

```bash
cargo install --git https://github.com/vinothhacks/db-mcp --locked db-mcp-server
db-mcp-server serve --transport stdio --config ./db-mcp.toml
```

#### Verify your install

```bash
db-mcp-server --version
db-mcp-server verify-config --config ./db-mcp.example.toml
```

If `db-mcp-server --help` lists `selftest`, run `db-mcp-server selftest` for an in-memory SQLite check.
Run `npm test` from a source checkout for the broader end-to-end checks.

#### Option C: Docker (self-hosted HTTP)

```bash
export DB_MCP_AUTH_TOKEN="$(openssl rand -hex 32)"
export DB_MCP_ADMIN_TOKEN="$(openssl rand -hex 32)"
docker compose up --build            # db-mcp on 127.0.0.1:8080 with the bundled example config
curl -s http://127.0.0.1:8080/health
```

#### Option D: from source

```bash
git clone https://github.com/vinothhacks/db-mcp && cd db-mcp
npm run build                        # cargo build --locked --release -p db-mcp-server
npm test                             # stdio + HTTP + CLI approval end-to-end
npm run verify:features              # exercises all 24 tools and prints a feature matrix
```

### Connect your coding agent

The server speaks MCP over stdio. Point your client at the installed binary and a config file.

**Claude Code**

```bash
claude mcp add db-mcp -- /abs/path/db-mcp-server serve --transport stdio --config /abs/path/db-mcp.toml
```

**Cursor / Windsurf / Claude Desktop** (`mcp.json`, `claude_desktop_config.json`)

```json
{
  "mcpServers": {
    "db-mcp": {
      "command": "/abs/path/db-mcp-server",
      "args": ["serve", "--transport", "stdio", "--config", "/abs/path/db-mcp.toml"]
    }
  }
}
```

**VS Code** uses a different shape: `.vscode/mcp.json` with a top-level `"servers"` key and `"type": "stdio"` per
server (not `mcpServers`). See the [VS Code recipe](docs/CLIENT-SETUP.md#vs-code-vscodemcpjson).

More client recipes, HTTP mode and the admin approval flow: [docs/CLIENT-SETUP.md](docs/CLIENT-SETUP.md).

### Configuration

`config/db-mcp.example.toml` is a complete, validated example. The important parts:

```toml
server_name = "db-mcp"
default_mode = "ReadOnly"                 # Development | ReadOnly | GovernedProduction
active_profiles = ["Explore", "Query", "Diagnose", "Change", "Schema"]

[http]
bind = "127.0.0.1:8080"
auth_token = "env:DB_MCP_AUTH_TOKEN"      # Bearer token for POST /mcp (optional)
admin_token = "env:DB_MCP_ADMIN_TOKEN"    # Bearer token for POST /admin/approve

[audit]
jsonl_path = "research/traces/audit.jsonl"
sqlite_path = "research/traces/audit.db"

[changes]
storage_path = "research/traces/changes.db"
policy_revision = "policy_v1"
default_ttl_seconds = 3600
approval_key = "env:DB_MCP_APPROVAL_KEY"   # HMAC key signing approvals (required for GovernedProduction apply)

[[connections]]
id = "prod-postgres"
engine = "Postgres"                       # Postgres | MySql | Sqlite
dsn = "env:DATABASE_URL"                  # literal DSN, env:VAR, or file:/path
mode = "GovernedProduction"
read_only = false
timeout_ms = 10000
max_rows = 500
max_bytes = 1048576
restricted_tables = ["internal_secrets"]
sensitive_columns = ["password_hash", "api_key", "secret_token"]
allowed_roles = ["agent", "developer", "dba", "admin"]

[[named_tools]]
name = "get_user_by_id"
connection = "prod-postgres"
statement = "SELECT id, email, role FROM users WHERE id = ?1"
read_only = true
[[named_tools.parameters]]
name = "user_id"
param_type = "integer"
required = true
```

Validate any config with `db-mcp verify-config --config <file>`. Secrets are never echoed: DSNs resolve through
`env:` / `file:` references and are redacted in logs, errors and audit records.

#### Operating modes

| Mode | Reads | Writes / DDL | Notes |
|---|---|---|---|
| `Development` | yes | direct | local fixtures, still bounded by limits |
| `ReadOnly` | yes | denied (`MUTATION_NOT_ALLOWED_IN_READ_ONLY`) | mutating CTEs and privileged functions blocked |
| `GovernedProduction` | yes | only via approved `chg_*` proposals | self-approval, replay, hash tampering and schema drift are rejected |

#### Governed change flow

```text
agent: propose_change  ->  chg_123 (PENDING, approval_hash)
admin: db-mcp approve --change-id chg_123 --approver release-admin      # CLI, or POST /admin/approve
agent: apply_change    ->  executes once, re-verifies hash + schema fingerprint, audited
```

`propose_change` applies the same connection policy as `execute_query` (restricted tables, multi-statement,
ReadOnly connections, privileged and administrative statements) and refuses plain reads (`NOT_A_CHANGE`);
`apply_change` checks the policy again. Only a pending proposal can be approved, once (`CHANGE_NOT_PENDING`).
Approvals are signed with an HMAC key (`changes.approval_key` or `DB_MCP_APPROVAL_KEY`, same key for the server
and `db-mcp approve`); without a key, GovernedProduction connections refuse `apply_change` (`APPROVAL_KEY_REQUIRED`).

## Usage example

Use a disposable `ReadOnly` SQLite connection with `sqlite://:memory:`. After MCP initialization, call `execute_query` with `SELECT 1 AS ready`. The verified result contains `structuredContent.status: ok` and `rows: [[1]]`.

[Copyable Windows instructions and config](docs/ACADEMY-FIRST-USE.md).

## Results

The published `v0.3.0` Windows x64 ZIP passed archive checksum, config verification, and the native SQLite stdio check. Current source verification also covers live disposable MySQL and SQL Server adapters and ontology behavior. [First-use evidence](docs/ACADEMY-FIRST-USE.md) · [Feature verification](docs/FEATURE-VERIFICATION.md)

## Limitations

Engines:

- **SQLite**: native.
- **MySQL 8**: live server over plain TCP (`mysql_async`). A read-only login (`GRANT SELECT, SHOW VIEW`) is enough; every session runs `READ ONLY`.
- **Microsoft SQL Server** (2016+ for Query Store, version detected at connect): live server over TDS with TLS and certificate validation by default, named instances, and SQL logins. A `db_datareader` login is enough. Queries run inside `BEGIN TRAN ... ROLLBACK`.
- **PostgreSQL**: deterministic embedded simulation (no wire-protocol client yet). MySQL can also be simulated with `backend = "simulated"`, which the bundled example config uses. Simulated responses always carry a warning, so an agent never mistakes them for production data. See the [capability matrix](research/findings/capability-matrix.md).

A live connection that cannot be reached fails with `CONNECTION_UNAVAILABLE`. It never falls back to the simulation.
Check a connection before you point an agent at it: `db-mcp-server check-connection --config db-mcp.toml --connection <id>`
prints server version, permissions, `SELECT 1`, object count and a warning if the account can write. Setup, DSN format and
grants per feature: [docs/CLIENT-SETUP.md](docs/CLIENT-SETUP.md) ("Connect to MySQL", "Connect to SQL Server").

Published Linux and macOS first use and exact-release MySQL and SQL Server checks are pending. The published `v0.3.0` binary predates `selftest`. Use an approved read-only login and environment-backed secrets for shared databases.

## Documentation

- [Architecture and Mermaid](docs/architecture.md)
- [SQLite worked example](docs/examples.md)
- [Client setup](docs/CLIENT-SETUP.md)
- [Ontology](docs/ontology/)
- [MIT license](LICENSE-MIT)
- [Apache-2.0 license](LICENSE-APACHE)

### Governed ontology (semantic layer)

The ontology turns schema objects into **certified** business definitions and answers questions only
from them. It never lets a model write free-form SQL.

```text
agent:    discover_ontology            -> unverified candidates (entities, attributes, FK relationships, metrics)
agent:    propose_semantic_definition  -> typed drafts ("order value" = SUM(orders.total_cents), filters, joins)
reviewer: db-mcp ontology review ...   -> certify one exact version (reviewer != proposer, admin/dba role)
reviewer: db-mcp ontology publish ...  -> immutable revision pinned to the schema fingerprint
agent:    plan_semantic_query          -> answerable | not_answerable | ambiguous | stale, with SQL + provenance
agent:    ask_semantic_question        -> runs the validated plan through the governed executor
```

- Definitions are versioned and immutable; only their lifecycle status changes (`discovered -> proposed -> certified -> published -> stale/deprecated`, or `rejected`).
- Certifications bind the definition content hash, schema fingerprint, reviewer and expiry (optionally HMAC-signed with `ontology.review_key`).
- Plans refuse instead of guessing: no certified metric, ambiguous metric names, unknown dimensions, sensitive columns and one-to-many joins that would double count all return `not_answerable` or `ambiguous`.
- Schema drift (dropped or retyped columns) marks dependent definitions `stale`; they stop generating SQL until re-certified, and pinned `plan_hash` values stop matching.
- Restricted tables never enter the ontology; sensitive columns can be described but never used as filters, metrics or grouping keys.
- Store: a dedicated SQLite metadata database (`[ontology] storage_path`), never the business database.

Admin channel (never exposed to agents):

```bash
db-mcp ontology list    --connection local-sqlite --status discovered --config db-mcp.toml
db-mcp ontology review  --connection local-sqlite --def-id metric:order_value --version 1 --action approve --reviewer alice --config db-mcp.toml
db-mcp ontology publish --connection local-sqlite --reviewer alice --config db-mcp.toml
db-mcp ontology eval    --connection local-sqlite --cases research/ontology/golden-local-sqlite.json --config db-mcp.toml
# or over HTTP with the admin token: POST /admin/ontology/review, POST /admin/ontology/publish
```

Design, security model and contracts: [docs/ontology/architecture.md](docs/ontology/architecture.md),
[docs/ontology/security.md](docs/ontology/security.md), [docs/ontology/contract.md](docs/ontology/contract.md).

### Tool reference

- Explore: `list_connections`, `search_objects`, `describe_object`, `trace_table_dependencies`, `get_procedure_call_graph`
- Query: `execute_query`, `explain_query`, `run_named_tool`
- Diagnose: `database_health`, `analyze_workload`, `recommend_indexes`
- Change: `propose_change`, `get_change`, `apply_change`
- Schema: `capture_schema`, `diff_schema`
- Ontology: `ontology_status`, `discover_ontology`, `search_terms`, `describe_term`, `trace_semantic_relationships`, `propose_semantic_definition`, `plan_semantic_query`, `ask_semantic_question`

Every success response carries the same envelope: `request_id`, `connection`, `status`, `columns`, `rows`,
`returned_rows`, `truncated`, `warnings`, `schema_version`, plus `_meta.provenance.untrusted_content = true` so
agents treat database content as data, not instructions. Denials are structured: `status: "denied"`, `code`,
`message`, `next_action`. Full contracts: `research/contracts/tool-contracts.json`.

Call any tool from a shell for debugging:

```bash
node scripts/mcp-call.js --config config/db-mcp.example.toml trace_table_dependencies '{"connection":"local-sqlite","table_name":"users","target_table":"order_items"}'
node scripts/mcp-call.js --raw tools/list
```

### Repository layout

```text
crates/            16 Rust crates (core, secrets, sql, catalog, policy, audit, executor, tools,
                   sqlite, postgres, mysql, pg-insights, changes, ontology, mcp, server)
npm/bin/db-mcp.js  npx launcher: resolves, downloads or builds the native binary
npm/test/          Node end-to-end suite (stdio, HTTP, CLI approval)
scripts/           mcp-call.js (ad-hoc client), feature-smoke.js (all-feature verification)
config/            example configuration
docs/              client setup, feature verification report
research/          contracts, capability matrix, provenance, license inventory
tests/             contract, integration and adversarial-security suite indexes (run by cargo)
```

### Development

```bash
cargo test --locked --workspace   # unit + contract + adversarial security + runtime integration
npm test                          # Node E2E over the npx launcher
npm run verify:features           # feature matrix (used by CI)
```

## License

Dual-licensed under MIT or Apache-2.0, at your option. See `LICENSE-MIT` and `LICENSE-APACHE`.
Reference projects studied during design (DBHub, Postgres MCP Pro, Google MCP Toolbox, Bytebase) are documented in
`research/licenses/license-inventory.md`; DB-MCP is a clean-room Rust implementation.
