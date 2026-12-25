# Database schema

SQLite, WAL mode, foreign keys on. Version is kept in `PRAGMA user_version` (currently 1).
The DDL in `src/database/database.cpp` (`kMigrations`) is authoritative. To change the schema,
append a migration; never edit a released one. Times are epoch milliseconds (UTC).

| Table | Purpose | Key |
|---|---|---|
| users | accounts, scrypt hashes, lockout | id |
| roles, permissions, role_permissions | a readable copy of the fixed role matrix | name |
| security_events | normalised events; `fingerprint` unique | id; indexes on ts, src_ip, action |
| alerts, alert_events | detections and their evidence | id |
| incidents, incident_alerts, incident_events, incident_notes | cases | id |
| assets | hosts seen, first and last time | name |
| threat_indicators | IOC list | value |
| detection_rules | per-rule configuration | id |
| model_versions | serialised anomaly models and metrics | id |
| notifications | in-app history | id |
| audit_logs | hash-chained actions | id |
| application_settings | settings, collectors, checkpoints | key |
| collector_diagnostics | rejected records, capped at 5000 | id |

All queries use bound parameters. The one dynamic identifier (event sort column) is checked
against a fixed list. Backup uses `VACUUM INTO`. Retention deletes old events that no alert or
incident references.
