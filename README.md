# Serilog Viewer

Desktop analyzer for Serilog JSON logs. Open a folder of daily files, follow one request from start to finish, group failures by cause, and investigate suspicious traffic. Encrypted Blackbox files from `Serilog.Sinks.Blackbox` and `serilog-blackbox` decrypt on this PC.

The viewer is read-only. It never changes the log files it opens. Analysis stays on the machine that runs it.

![Summary of loaded Serilog events](docs/screenshots/summary.png)

## What it provides

Serilog Viewer is for developers and support engineers who already write Serilog or Blackbox files and need to answer:

- What failed, and is it new, spiking, or back again?
- What happened on this `TraceId`, in order, and how long did each step take?
- Which endpoint is slow, and which calls failed?
- Do the logs show probing, a password spray, injection, or a role change?
- Which packages and .NET versions in our apps have known CVEs?

It reads ordinary Serilog `.json` / `.jsonl` files and Blackbox files. There is no database and no collector service to run.

## Features

### Summary

See totals by level, failed calls, p95 latency, a call heatmap, the slowest endpoints, and the error causes in the loaded period. Export the summary as PDF.

### Events

Search message, properties, and exception text. Filter by level, HTTP status, bookmarks, time of day, `SourceContext`, `TenantId`, and `UserId`. Export the current grid to Excel.

![Events grid with filters](docs/screenshots/events.png)

### Event analysis

Open one row to see the call flow for that request, elapsed time, status, client IP, server, `TraceId`, exception, and raw JSON. Export the event as PDF or the related calls as CSV.

![Event analysis with call flow](docs/screenshots/event-analysis.png)

### Errors

Count each failed request once and group requests by the real cause: exception type, message without values, and the first stack frame in your own code. Mark a group as fixed and see when it returns.

![Error groups by cause](docs/screenshots/errors.png)

### Investigate

Scan the loaded calls for injection, scanner paths, attack tools, failed authentication, OTP abuse, and role changes. Review findings, follow the attack map, and export an incident PDF. The viewer reads logs; it does not block traffic.

![Investigate findings from sample logs](docs/screenshots/investigate.png)

### Attack rules

Turn rules on or off, change thresholds, skip health paths, add your own risks, and keep a list of known admins. Each app can keep its own rule set.

![Attack rules](docs/screenshots/attack-rules.png)

### Known risks

Check the packages and .NET versions in your own apps against public CVE lists. Add a local folder, a Git URL, or an Azure DevOps path and branch.

![Known risks](docs/screenshots/known-risks.png)

### Analytics and Watch

Analytics shows latency and failure rate per endpoint. Watch keeps named rules for calls such as failed logins, and can alert while **Live** is on.

![Analytics for one endpoint](docs/screenshots/analytics.png)

![Watch rule for failed logins](docs/screenshots/watch.png)

### Setup and encrypted logs

Save each log folder once. Paste the same Base64 key as `Blackbox__Encryption__Key` to read Blackbox files. Without the key, rows still show `TraceId`, path, and status; messages, bodies, and errors stay hidden.

![Setup with a saved log folder](docs/screenshots/setup.png)

## Requirements

- Windows
- [Rust](https://rustup.rs/) with the MSVC toolchain
- [Dioxus CLI](https://dioxuslabs.com/learn/0.7/getting_started) if you use `dx serve`
- .NET 8 SDK to pack `Serilog.Sinks.Blackbox`
- Node.js 20 or newer to pack `serilog-blackbox`

## Run from source

```powershell
git clone https://github.com/TheunsBarnardt/serilog-viewer.git
cd serilog-viewer
cargo run --features desktop
```

Or:

```powershell
dx serve --desktop
```

Release build:

```powershell
cargo build --release --features desktop
```

The binary is `target\release\serilog-viewer.exe`. A Dioxus release build lands under `target\dx\serilog-viewer\release\windows\app\`.

## Open logs

1. Start the viewer.
2. Open **Setup** and save the folder that holds your Serilog or Blackbox files.
3. For Blackbox files, paste the decrypt key.
4. Use **Summary**, **Events**, **Errors**, **Investigate**, **Known risks**, and **Analytics**.

Sample logs for the screenshots are in [`docs/demo-logs`](docs/demo-logs). They describe a fictional Checkout.Api and contain no client data. Point Setup at that folder to reproduce the screens.

The screen-by-screen guide is in [docs/USAGE.md](docs/USAGE.md).

## Log from an app

Blackbox writes one JSON event per line. Readable fields such as `TraceId`, path, and status stay in the clear. Message, bodies, headers, SQL, and errors sit in `Enc`. The format is in [BLACKBOX-ENCRYPTION.md](BLACKBOX-ENCRYPTION.md).

Pack the packages from this repo:

```powershell
dotnet pack dotnet\Serilog.Sinks.Blackbox\Serilog.Sinks.Blackbox.csproj -c Release -o nupkgs
dotnet add package Serilog.Sinks.Blackbox --source .\nupkgs
```

```powershell
cd packages\serilog-blackbox
npm pack
```

Then point the app at the `.tgz`, or keep a project reference. Setup for .NET, browser, and Node is in [docs/LOGGING.md](docs/LOGGING.md).

A web app or API:

```csharp
using Serilog;

var builder = WebApplication.CreateBuilder(args);
builder.AddBlackbox();

var app = builder.Build();
app.UseBlackbox();
app.MapBlackboxEvents();
```

Set `Blackbox__Encryption__Key` to a 32-byte Base64 key:

```powershell
[Convert]::ToBase64String([Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
```

## Docs

- [Usage](docs/USAGE.md)
- [Logging setup](docs/LOGGING.md)
- [Blackbox encryption](BLACKBOX-ENCRYPTION.md)
- [Contributing](CONTRIBUTING.md)
- [Security](SECURITY.md)

## License

This project is free for anyone to use, copy, change, and share, including in commercial work. It is under the [MIT License](LICENSE).
