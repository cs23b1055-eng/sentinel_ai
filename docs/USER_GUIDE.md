# User guide

**First run** creates the administrator. Roles: *admin* (everything), *analyst* (ingest, triage,
intelligence), *viewer* (read only).

| Page | Use |
|---|---|
| Dashboard | totals, trends, recent alerts and incidents, collector health |
| Live Monitoring | newest events, refreshes itself; Pause to inspect; import or generate data |
| Security Events | search, filter and page through history; click a row for details |
| Threat Detection | edit rules; train, run, enable or disable the anomaly model |
| Alerts | triage, create incidents, send to the assistant |
| Incidents | status New > Investigating > Contained > Resolved > Closed; notes; timeline |
| Threat Intelligence | add, import or remove indicators |
| AI Assistant | preview the evidence, then analyse |
| Reports | PDF, HTML, CSV |
| Audit Logs | administrators only |
| Settings | working hours, retention, notifications, AI, log sources, users, backup, theme |

## Log sources
Settings > Log sources. A file source follows the file from where it left off. Reading
`/var/log/auth.log` usually needs membership of the `adm` group. Unparsed lines are listed on
the same page. Supported formats: ISO-8601 and classic syslog, sshd, sudo, PAM, UFW and dnsmasq
messages, and JSON lines (`timestamp` and `action` required for custom applications).

## AI providers
Choose one in Settings. `ollama` needs a model name and a running Ollama. `openai` defaults to a
local llama.cpp server on port 8080. For `anthropic`, export `SENTINEL_AI_API_KEY`, tick the
consent box, and note that alert evidence leaves your machine.

## Command line
`sentinel-cli --help`. Example: `sentinel-cli --db soc.db init`, then `add-collector file
/path/to.log` and `monitor`. The desktop database is at
`~/.local/share/SentinelAI/sentinel.db`.
