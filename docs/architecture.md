# db-mcp architecture

[![The schema catalog exposes lineage to MCP tools. SQL and policy checks gate the executor before live or simulated routing, with a separate audit record.](assets/architecture.png)](assets/architecture.svg)

MCP and HTTP requests reach registered tools. The catalog serves object and lineage queries; the executor enforces row, byte and time limits around adapter calls. Ontology and governed changes have separate approval paths.

```mermaid
flowchart TD
    M[MCP tools] -->|schema and lineage| C[db-mcp-catalog]
    M -->|query request| P[db-mcp-policy and db-mcp-sql]
    P -->|validated request| E[db-mcp-executor]
    E -->|live| L[SQLite, MySQL, SQL Server]
    E -->|configured simulation| S[PostgreSQL or simulated MySQL]
    L --> R[Bounded rows and status]
    S -->|simulation warning| R
    E -->|log outcome| A[(db-mcp-audit)]
```

Catalog operations expose schema dependencies and procedure call graphs. For SQL, the policy and SQL layers check the configured connection, statement, and profile. Execution applies timeout, row, and byte bounds. `db-mcp-audit` stores redacted outcomes and SQL fingerprints. A live connection failure returns `CONNECTION_UNAVAILABLE`.

SQLite, MySQL 8 and SQL Server have live adapters. PostgreSQL uses deterministic embedded simulation, and MySQL has an opt-in simulated backend. Simulated responses carry warnings. Schema changes and new ontology definitions have their own approval and review paths.

- [Connection and policy setup](CLIENT-SETUP.md)
- [Verified capability details](FEATURE-VERIFICATION.md)
- [Ontology trust boundaries](ontology/)
- [SQLite worked example](examples.md)
