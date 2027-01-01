# Log from an app or API

`Serilog.Sinks.Blackbox` (in `dotnet/`) writes events straight to daily files on the server. There is no service or database to install. Every line names the application it came from. Messages, bodies, headers, SQL and errors are encrypted; the viewer decrypts them.

## Pack and reference the packages

These packages are in this repository. They are not on a public NuGet or npm feed.

```powershell
dotnet pack dotnet\Serilog.Sinks.Blackbox\Serilog.Sinks.Blackbox.csproj -c Release -o nupkgs
dotnet add package Serilog.Sinks.Blackbox --source .\nupkgs
```

You can also add a project reference to `dotnet/Serilog.Sinks.Blackbox/Serilog.Sinks.Blackbox.csproj`.

```powershell
cd packages\serilog-blackbox
npm pack
```

Commit the `.tgz` in the consuming app, for example in `vendor/`, so its pipeline needs no feed login:

```json
"serilog-blackbox": "file:vendor/serilog-blackbox-1.0.0.tgz"
```

## .NET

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

An app that builds its own documents can use the parts: `BlackboxFile`, `BlackboxEncryption`, `ClientAddress` and `MapBlackboxEvents(write)`.

## Browser and Node apps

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
