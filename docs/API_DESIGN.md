# Internal API

There is no network API. Front ends use `SentinelService` (`include/sentinel/core/service.hpp`):

- ingestion: `ingest_events`, `ingest_records`, `import_file`, `simulate`
- collectors: `add_collector`, `poll_collectors`, `start`, `stop`
- configuration: `settings`, `save_rule`, `load_rules_file`, `add_indicator`, `import_indicators`
- triage: `set_alert_status`, `incidents()`
- model: `train_model`, `run_anomaly_detection`, `set_model_active`
- administration: `auth()`, `backup`, `apply_retention`

Methods taking a `Session&` enforce permissions and throw `AuthError`. `ingest_*` and
`poll_collectors` are internal pipeline calls without a session.

Extension points: `ICollector` (new log sources), `IIntelProvider` (indicator feeds; declared,
no implementation yet). AI providers are added in `src/ai/assistant.cpp` (`build_request`,
`response_text`).

## Canonical JSON event
```json
{"timestamp":"2026-01-01T10:00:00Z","action":"login_failure","host":"web01",
 "user":"amy","src_ip":"10.0.0.2","message":"optional"}
```
