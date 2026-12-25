# Serilog Viewer

Desktop Serilog NDJSON analyzer built with Dioxus and a Rust/UI-inspired (shadcn-style) layout.

## Run

```bash
cd C:\Work\serilog-viewer
dx serve --desktop
```

Or:

```bash
cargo run --features desktop
```

## Use

1. **Setup** — save each log folder once. The viewer loads the latest day (including rolled `_001` files) from every enabled path. Choose Today, Yesterday, a date, or the last N days. Auto-load on startup is optional.
2. **Blackbox MongoDB** — in Setup, enable the read-only MongoDB source. Default URI `mongodb://localhost:27017`, database `BlackboxLogs`. Paste the same Base64 decrypt key as the API `Blackbox__Encryption__Key`. The viewer queries `api_requests`, `api_exceptions`, `database_operations`, `security_events`, and `performance_metrics` for the selected period, then decrypts payload fields (`RequestBody`, headers, SQL parameters, exceptions). Without the key, rows still list `TraceId` and path, but bodies stay hidden. Use **Test connection** before loading. Prefer a read-only MongoDB user. The connection string and decrypt key stay in local prefs (`%LOCALAPPDATA%\serilog-viewer\ui-prefs.json`), not in the repo.
3. **Open logs > Load presets** — reload folders and BlackboxLogs without picking files again. **Open logs > Reload from source** re-scans the preset sources when the last load came from Setup. **Refresh** checks files and BlackboxLogs for new events immediately and keeps the current view.
4. **Open logs > Open files** — pick one or more `.json` / `.jsonl` Serilog files (any filename).
5. **Open logs > Open folder** — choose Today, Yesterday, a date, latest day, or last N days. Nested folders are scanned.
6. On **Events**, filter by level, search text, status family, and bookmarks above the grid. **More filters** holds the query bar, date range, time of day, SourceContext, property key/value, TenantId, UserId, Blackbox collection, and saving the current filters as a view. Events filters apply to Events and Event analysis only; Summary, Errors, Analytics, and Watch stay on the full loaded set. `/` focuses search. Timezone, redaction, and skipped lines are under **Options**.
7. Select a row to see the rendered message, exception, pretty JSON, and the RequestId/TraceId waterfall. For MongoDB loads, opening Event analysis also queries BlackboxLogs by TraceId so related request, security, database, and exception documents can be reconstructed. `j`/`k` move, Enter opens, `t` opens the trace, `b` bookmarks.
8. Use **Errors** for exception clusters, **Analytics** for endpoint latency, and live tail to follow today’s files, rolls, and BlackboxLogs. Tail refreshes every 1.5s. A newer Blackbox `_id` triggers a data refresh, **Refresh** runs that check immediately, and the Summary header shows the last update date and time.

Sample logs (optional): `C:\Logs\wealth-online`.

The viewer never writes to MongoDB, never creates indexes, and does not treat other local databases such as `CentralLogs` as Blackbox.
