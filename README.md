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

1. **Open files** — pick one or more `.json` Serilog NDJSON files (any filename).
2. **Open folder** — load every `*.json` in a directory.
3. Filter by level, search text, SourceContext, log Timestamp date range, and property key/value.
4. Select a row to see the rendered message, exception, and pretty JSON with VS Code Dark+ colors.

Sample logs (optional): `C:\Logs\wealth-online`.
