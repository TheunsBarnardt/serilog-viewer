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

1. **Setup** — save each log folder once. The viewer loads the latest day (including rolled `_001` files) from every enabled path. Choose Today, Yesterday, a date, the last N days, or all days. Auto-load on startup is optional.
2. **Blackbox MongoDB** — in Setup, enable the read-only MongoDB source. Default URI `mongodb://localhost:27017`, database `BlackboxLogs`. Paste the same Base64 decrypt key as the API `Blackbox__Encryption__Key`. The viewer queries `api_requests`, `api_exceptions`, `database_operations`, `security_events`, and `performance_metrics` for the selected period, then decrypts payload fields (`RequestBody`, headers, SQL parameters, exceptions). Without the key, rows still list `TraceId` and path, but bodies stay hidden. Use **Test connection** before loading. Prefer a read-only MongoDB user. The connection string and decrypt key stay in local prefs (`%LOCALAPPDATA%\serilog-viewer\ui-prefs.json`), not in the repo.
3. **Open logs > Load presets** — reload folders and BlackboxLogs without picking files again. **Open logs > Reload from source** re-scans the preset sources when the last load came from Setup. **Refresh** checks files and BlackboxLogs for new events immediately and keeps the current view.
4. **Open logs > Open files** — pick one or more `.json` / `.jsonl` Serilog files (any filename).
5. **Open logs > Open folder** — load all days by default, or choose Today, Yesterday, a date, latest day, or last N days. Nested folders are scanned.
6. On **Events**, filter by level, search text, status family, and bookmarks above the grid. **More filters** holds the query bar, date range, time of day, SourceContext, property key/value, TenantId, UserId, Blackbox collection, and saving the current filters as a view. Events filters apply to Events and Event analysis only; Summary, Errors, Analytics, and Watch stay on the full loaded set. `/` focuses search. Timezone, redaction, and skipped lines are under **Options**.
7. Select a row to open **Event analysis** in a dialog: rendered message, exception, pretty JSON, and the RequestId/TraceId waterfall. For MongoDB loads, opening Event analysis also queries BlackboxLogs by TraceId so related request, security, database, and exception documents can be reconstructed. `j`/`k` move, Enter opens, `t` opens the trace, `b` bookmarks, Escape closes the dialog.
8. Use **Errors** and **Investigate** (below), **Analytics** for endpoint latency, and live tail to follow today’s files, rolls, and BlackboxLogs. Tail checks every 30s and only loads files or Blackbox documents that are not already in memory. A newer Blackbox `_id` triggers a data refresh, **Refresh** runs that check immediately, and the Summary header shows the last update date and time.

## Find and fix errors

**Errors** counts each failed request once, even when it wrote several log events, and groups requests by their real cause: exception type, message without values, and the first stack frame in your own code. The busiest group is on top.

- **New**, **Spiking**, **Ongoing** and **Stopped** compare the latest hour with the time before it, or the latest day when three or more days are loaded.
- Open a group for **What is different**: servers, missing or empty parameters and times that are common in failed calls and rare in successful calls to the same endpoint.
- Groups caused mostly by suspicious sources are listed separately and link to Investigate.

## Investigate an attack

1. Load the logs for the period, then open **Investigate**. It looks for injection, scanner paths, failed authentication, bursts of rejected calls, calls that were rejected and then allowed, walking through records, and changes to roles, logins and accounts.
2. All findings and counts come from the Serilog events. If the events have no client address, **Client addresses** can add it from a Cloudflare export (`.xlsx` or `.csv` with time, IP address, method, path and status columns). This is optional and only says who made a call. To get it from Serilog itself, log `ClientIp` and `UserId` on every request in the API.
3. The **attack map** runs from source to data read. Solid links are shown by the logs, dashed links are inferred. Drag to move, scroll to zoom, drag a box to move it, and click a box for the reasons and calls behind it. **Replay** plays the steps in time order, and **Steps** shows them as a list.
4. **What was affected** lists clients, accounts and users as Changed, Likely exposed, Possible or Attempted only.
5. Mark findings, sources, addresses and records as Confirmed, Ruled out or Legitimate, with a note. Anything ruled out or legitimate leaves the map and the counts. Marks are saved in `%LOCALAPPDATA%\serilog-viewer\investigation-marks.json` under hashed keys. Notes are saved as typed, so keep client details out of them.
6. **Export** saves an incident report (PDF, with the map) or the affected list (Excel). Both mask client numbers, IDs and emails unless **Include full IDs and emails** is ticked.

Responses are not in the logs, so "Likely exposed" means a call for that record succeeded. The page lists what the loaded logs cannot show. All analysis runs on this PC and the log files are never changed.

To check the detection against real files without printing client data:

```powershell
$env:INCIDENT_LOGS = "C:\path\first.json;C:\path\second.json"
$env:INCIDENT_CLOUDFLARE = "C:\path\export.xlsx"   # optional
cargo test real_ -- --ignored --nocapture
```

Sample logs (optional): `C:\Logs\wealth-online`.

The viewer never writes to MongoDB, never creates indexes, and does not treat other local databases such as `CentralLogs` as Blackbox.
