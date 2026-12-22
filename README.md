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
2. **Load presets** — reload those folders without picking files again. **Reload** re-scans the preset folders when the last load came from Setup.
3. **Open files** — pick one or more `.json` Serilog NDJSON files (any filename).
4. **Open folder** — load every `*.json` in a directory.
5. Filter by level, search text, SourceContext, log Timestamp date range, and property key/value.
6. Select a row to see the rendered message, exception, and pretty JSON with VS Code Dark+ colors.

Sample logs (optional): `C:\Logs\wealth-online`.
