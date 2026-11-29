# Check a read-only SQLite connection

[![Initialize MCP against read-only in-memory SQLite, call execute_query with SELECT 1 AS ready, and inspect status ok and rows [[1]].](assets/workflow.png)](assets/workflow.svg)

This fixture uses the native SQLite adapter and the published `v0.3.0` Windows x64 ZIP. Start with the archive and checksum steps in the [Academy first-use guide](ACADEMY-FIRST-USE.md). Use this minimal config in a disposable directory:

```toml
default_mode = "ReadOnly"
active_profiles = ["Query"]

[[connections]]
id = "academy-sqlite"
engine = "Sqlite"
dsn = "sqlite://:memory:"
mode = "ReadOnly"
read_only = true
```

Run `db-mcp-server verify-config --config first-use.toml`, then point your client at `db-mcp-server serve --transport stdio --config first-use.toml`. On the same connection, send `initialize` (`2024-11-05`) and `notifications/initialized`. Call:

```json
{"name":"execute_query","arguments":{"connection":"academy-sqlite","sql":"SELECT 1 AS ready"}}
```

Check `structuredContent.status` for `ok` and `structuredContent.rows` for `[[1]]`. Audit records are separate from the query response. [Exact PowerShell and JSON-RPC sequence](ACADEMY-FIRST-USE.md)
