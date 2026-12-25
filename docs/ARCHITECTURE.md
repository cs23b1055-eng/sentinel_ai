# Architecture

```
log files / journal / Windows log / generator
        |  collectors (RawRecord: line + origin)
        v
  parser -> normalise -> validate  --rejected--> collector_diagnostics
        |
        v  deduplicate (fingerprint), store
  DetectionEngine (rules + IOC)       AnomalyModel (on demand)
        \____________________________/
                    | Detection
                    v
        Store::upsert_alert (merge, score) -> notifications
                    |
        incidents / reports / AI evidence
```

| Component | Location | Responsibility |
|---|---|---|
| `sentinel_core` | `include/`, `src/` | All logic. No Qt. |
| `sentinel_ui` | `ui/` | Qt Widgets; calls the service, holds no rules |
| `sentinel-cli` | `src/cli/` | Headless front end |

`SentinelService` (`src/core/service.cpp`) is the single entry point for both front ends.
Permission checks happen there and in `IncidentService`, not in the UI.

## Threads
- GUI thread: queries and rendering.
- One collector thread (`SentinelService::start`).
- Short-lived workers for import, simulation, training and detection.
- AI requests use Qt's asynchronous networking.

`Database` owns a recursive mutex. The pipeline mutex guards the engine and collectors and is
always taken before the database mutex. Ingest commits every 500 events so readers do not stall.

## Decisions that differ from the brief
- `ui/` is flat instead of `windows/widgets/dialogs/models`; it is about ten files.
- AI HTTP transport lives in the UI layer (Qt Network). The core only builds requests and
  validates replies, which keeps it Qt-free and testable without a network.
- The Isolation Forest and k-means are native C++. No ONNX Runtime or mlpack dependency.
- spdlog and fmt are used header-only to avoid extra runtime libraries.
- `investigation/` holds incidents; `platform/` holds only the Windows adapter.
