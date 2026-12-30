# Serilog Viewer

Desktop Serilog NDJSON analyzer built with Dioxus and a Rust/UI-inspired (shadcn-style) layout.

## Log from an app or API

`Serilog.Sinks.Blackbox` (in `dotnet/`) writes events straight to daily files on the server. There is no service or database to install. Every line names the application it came from. Messages, bodies, headers, SQL and errors are encrypted; the viewer decrypts them.

A web app or API:

```csharp
using Serilog;

var builder = WebApplication.CreateBuilder(args);
builder.AddBlackbox();          // the application name is the project name

var app = builder.Build();
app.UseBlackbox();              // records every request; put it before other middleware
app.MapBlackboxEvents();        // only when a browser app sends its events here
```

A console app or job:

```csharp
Log.Logger = new LoggerConfiguration().WriteTo.Blackbox("Nightly.Job").CreateLogger();
```

The one setting to fill in is the key, best as the environment variable `Blackbox__Encryption__Key`. Use the same key for every app, so the viewer needs only one. To make one: `[Convert]::ToBase64String([Security.Cryptography.RandomNumberGenerator]::GetBytes(32))` in PowerShell 7. Without a key the app still runs and logs, but leaves the encrypted fields out.

| Setting | Default |
| --- | --- |
| `Blackbox:Encryption:Key` | none |
| `Blackbox:LogPath` | `C:\Logs\<application>\blackbox-.json` |
| `Blackbox:Application` | project name |
| `Blackbox:RetentionDays` | 180 |
| `Blackbox:MaxFileBytes` | 100 MB, then a new file starts |
| `Blackbox:MaxBodyBytes` | 1 MB; longer request bodies are not recorded |

The app's account needs write access to the log folder. If it cannot write, it says so on the error output and keeps running. Levels and other sinks go in the usual `Serilog` section.

Install the package from the `Wealth.Digital` feed: `dotnet add package Serilog.Sinks.Blackbox`. An app that builds its own documents, like Wealth.Online.Api, can use the parts: `BlackboxFile`, `BlackboxEncryption`, `ClientAddress` and `MapBlackboxEvents(write)`.

### Browser and Node apps

The npm package is in `packages/serilog-blackbox`. Run `npm pack` there and commit the `.tgz` in the app, for example in `vendor/`, so its pipeline needs no feed login:

```json
"serilog-blackbox": "file:vendor/serilog-blackbox-1.0.0.tgz"
```

A browser app sends its uncaught errors to the server it already uses. Add `captureFetch: true` to log every fetch call too.

```js
import { installBrowser } from 'serilog-blackbox/browser';
const log = installBrowser({ application: 'Checkout.Ui', url: 'https://my-api/blackbox' });
log.information('Checkout started');
```

A Node server writes the same files as a .NET app. This records every request, `console.warn`, `console.error` and crashes:

```js
import { installNode } from 'serilog-blackbox/node';
installNode({ application: 'Checkout.Web' });
```

It uses `Blackbox__Encryption__Key`, `Blackbox__LogPath`, `Blackbox__Environment`, `Blackbox__RetentionDays` and `Blackbox__MaxFileBytes`. In Next.js, call it from `register()` in `instrumentation.ts`, when `NEXT_RUNTIME` is `nodejs`. To accept browser events, add `app/blackbox/v1/events/route.ts`:

```js
export { browserEvents as POST } from 'serilog-blackbox/node';
```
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

1. **Setup** — save each log folder once. The viewer loads the latest day (including rolled `_001` files) from every enabled path. Use **Disable** or **Enable** on a folder row to leave it saved without loading it, then turn it back on later. Choose Today, Yesterday, a date, the last N days, or all days. The date control in the toolbar and Setup loads previous days from those same folders. Auto-load on startup is optional.
2. **Encrypted logs** — in Setup, paste the same Base64 key as `Blackbox__Encryption__Key` to read Blackbox files. Without the key, rows still list `TraceId`, path and status, but messages, bodies and errors stay hidden. The key stays in local prefs (`%LOCALAPPDATA%\serilog-viewer\ui-prefs.json`), not in the repo.
3. **Open logs > Load presets** — reload folders without picking files again. Use the date arrows or calendar in the toolbar to load a previous day. Changing the date, reloading, or loading another set of logs keeps the screen you were already on. **Open logs > Reload from source** re-scans the preset sources when the last load came from Setup. **Refresh** checks the files for new events immediately and keeps the current view.
4. **Open logs > Open files** — pick one or more `.json` / `.jsonl` Serilog files (any filename).
5. **Open logs > Open folder** — load all days by default, or choose Today, Yesterday, a date, latest day, or last N days. Nested folders are scanned.
6. On **Events**, filter by level, search text, status family, and bookmarks above the grid. **More filters** holds the query bar, date range, time of day, SourceContext, property key/value, TenantId, UserId, Blackbox collection, and saving the current filters as a view. Events filters apply to Events and Event analysis only; Summary, Errors, Analytics, and Watch stay on the full loaded set. `/` focuses search. Timezone, redaction, and skipped lines are under **Options**.
7. Select a row to open **Event analysis** in a dialog with the **Call flow** of related events in the order they ran, with the timing bar for each step. The selected event opens in a drawer on the right with elapsed time, status, client IP, server, TraceId, exception, and raw JSON. For Blackbox logs the client IP is the caller from `CF-Connecting-IP` or `X-Forwarded-For` when those were logged; a different logged address is kept as `ProxyIp`. Click a call-flow step to inspect that step in the same drawer; double-click it to jump to that event’s raw JSON in the drawer. **Expand** maximises the dialog so the calls are easier to read; the title and toolbar stay at the top while you scroll. **Export PDF** saves a formatted report of that event, exception, call flow, and raw JSON. **Export trace** still writes the related events as CSV. `j`/`k` move, Enter opens, `t` opens the trace, `b` bookmarks, Escape closes the dialog.
8. Use **Errors** and **Investigate** (below), **Analytics** for endpoint latency, and live tail to follow today’s files and rolls. Tail checks every 30s and only loads events that are not already in memory. **Refresh** runs that check immediately, and the Summary header shows the last update date and time.

## Alerts

While **Live** is on, the viewer tells you about what is new since the logs were loaded, also when its window is minimised:

- a new **High** finding on Investigate
- an error group that is new, spiking, never seen before or back again
- a **Watch** rule that matched, or reached its limit

A Windows notification shows only the kind of alert and a count. The bar in the app says more and opens the right page. Loading other logs or another day starts again without alerts. Findings and sources marked Legitimate or Ruled out stay quiet. Turn alerts off under **Options > Alerts**. Alerts stop when Live is paused or the viewer is closed. Windows lists them under "Windows PowerShell", because the viewer is not an installed app.

A Watch rule without a limit alerts on every new match, which is a lot for a busy endpoint. Edit the rule and fill in **Alert at** and **Within**, for example 10 calls within 5 minutes.

## Find and fix errors

**Errors** counts each failed request once, even when it wrote several log events, and groups requests by their real cause: exception type, message without values, and the first stack frame in your own code. The busiest group is on top.

- **New**, **Spiking**, **Ongoing** and **Stopped** compare the latest hour with the time before it, or the latest day when three or more days are loaded.
- **Never seen before** was first recorded in the last 24 hours of the logs. **Returned** came back after you chose **Mark as fixed**, or after 7 loaded days without it. The first load only learns. The history is saved in `%LOCALAPPDATA%\serilog-viewer\known-errors.json` as hashes and dates, without any error text.
- Open a group for **What is different**: servers, missing or empty parameters and times that are common in failed calls and rare in successful calls to the same endpoint.
- Groups caused mostly by suspicious sources are listed separately and link to Investigate.

## Investigate an attack

1. Load the logs for the period. Analysis starts in the background. If anything suspicious is found, **Investigate** shows a red count and the page opens with an **Attack activity found** alert. The same alert is written at the top of the incident PDF. Investigate looks for query and command injection, Log4Shell lookups, requests to internal addresses, scanner paths and attack tools, failed authentication (also spread over a day), many OTP requests or wrong OTPs, bursts of rejected calls, calls that were rejected and then allowed, walking through records, and changes to roles, logins and accounts. With Blackbox it also reads request bodies and `security_events`. A finding names the body field, never its value, and passwords, tokens and OTPs in a body are not read. **Weak signs** lists what is not enough to call a source suspicious. OTP and slow login checks need a client address, user or account in the logs.
2. All findings and counts come from the Serilog events. If the events have no client address, **Client addresses** can add it from a Cloudflare export (`.xlsx` or `.csv` with time, IP address, method, path and status columns). This is optional and only says who made a call. To get it from Serilog itself, log `ClientIp` and `UserId` on every request in the API.
3. The **attack map** runs from source to data read. Solid links are shown by the logs, dashed links are inferred. Drag to move, scroll to zoom, drag a box to move it, and click a box for the reasons and calls behind it. **Replay** plays the steps in time order, and **Steps** shows them as a list.
4. **What was affected** lists clients, accounts and users as Changed, Likely exposed, Possible or Attempted only.
5. Mark findings, sources, addresses and records as Confirmed, Ruled out or Legitimate, with a note. Anything ruled out or legitimate leaves the map and the counts. Marks are saved in `%LOCALAPPDATA%\serilog-viewer\investigation-marks.json` under hashed keys. Notes are saved as typed, so keep client details out of them.
6. **Export** saves an incident report (PDF) or the affected list (Excel). The file name uses the report date from the loaded logs, for example `incident-report-20261218.pdf`. The PDF is the full Investigate page: summary, the attack map, the attack flow in time order with the reasons, records, links and calls behind each step, findings, what was affected, sources and client addresses. Long map columns stay folded on the map page; the flow lists every step. Both files mask client numbers, IDs and emails unless **Include full IDs and emails** is ticked.

Responses are not in the logs, so "Likely exposed" means a call for that record succeeded. The page lists what the loaded logs cannot show. All analysis runs on this PC and the log files are never changed.

To check the detection against real files without printing client data:

```powershell
$env:INCIDENT_LOGS = "C:\path\first.json;C:\path\second.json"
$env:INCIDENT_CLOUDFLARE = "C:\path\export.xlsx"   # optional
cargo test real_ -- --ignored --nocapture
```

Sample logs (optional): `C:\Logs\wealth-online`.

The viewer never changes log files.
