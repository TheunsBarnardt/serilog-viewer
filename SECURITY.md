# Security

Serilog Viewer reads log files on the machine that runs it. Blackbox files can hold request bodies, headers, SQL, and errors after you enter the decrypt key.

## Report a problem

Do not open a public issue for a security problem.

Use GitHub's private vulnerability report on this repository: **Security > Report a vulnerability**.

Include:

- the version or commit
- what an attacker can do
- the steps to reproduce it with sample data, never with real client logs

## What this app stores

- The decrypt key stays in `%LOCALAPPDATA%\serilog-viewer\ui-prefs.json` on that PC.
- Known-error history stores hashes and dates, not error text.
- Investigation notes are saved as typed. Keep client details out of them.

The viewer never changes the log files it opens.
