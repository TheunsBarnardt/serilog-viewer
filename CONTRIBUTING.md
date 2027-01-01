# Contributing

Thanks for looking at Serilog Viewer.

## Before you change code

1. Open an issue that says what is wrong or what you want to add.
2. Keep a change to one problem.
3. Do not put real log files, encryption keys, connection strings, or client data in the repo, an issue, or a pull request.

## Run the checks

```powershell
cargo test --features desktop
dotnet test dotnet\Serilog.Sinks.Blackbox.Tests\Serilog.Sinks.Blackbox.Tests.csproj
cd packages\serilog-blackbox
npm test
```

Ignored tests that need real log files stay local. Point `INCIDENT_LOGS` at your own files when you run them.

## Pull requests

- Describe the user-facing change in the README or in `docs/` when the screens or setup steps change.
- Keep the viewer read-only. It must not write to the log files it opens.
