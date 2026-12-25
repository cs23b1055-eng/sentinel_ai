# SentinelAI

**Step-by-step instructions: [HOW_TO_RUN.txt](HOW_TO_RUN.txt)**

A desktop security monitoring and investigation tool written in C++20 with Qt 6. It collects
logs, normalises them, applies detection rules and an anomaly model, and supports incident
investigation. The core works fully offline; an AI model is optional.

This is a first release for learning, demonstration and further development. It is **not** a
certified or production-hardened security product. See [Known limitations](#known-limitations).

## Features
- Log sources: log files (with rotation and resume), the systemd journal, a synthetic generator,
  and a Windows Event Log adapter (compile-checked only).
- Ten configurable detection rules, IOC matching, MITRE ATT&CK labels and a documented risk score.
- Isolation Forest anomaly detection with model versions that can be disabled.
- Decision tree over your triage decisions and K-means grouping of sources.
- Indicator feeds (download only), optional SQLCipher encryption, API key in the desktop keyring.
- Alerts, incidents (status workflow, notes, evidence, timeline) and notifications.
- AI assistant: Anthropic, OpenAI-compatible (including a llama.cpp server) or Ollama, plus a
  built-in rule-based explainer when no model is configured.
- Reports in PDF, HTML and CSV. Accounts, three roles and a hash-chained audit log.
- `sentinel` (desktop) and `sentinel-cli` (headless).

## Prerequisites
Ubuntu 24.04 (tested), GCC 13+, CMake 3.24+, Qt 6.4+, SQLite, OpenSSL 3, nlohmann/json,
spdlog, fmt and GoogleTest. Details: [docs/BUILD_GUIDE.md](docs/BUILD_GUIDE.md).

## Build, test, run
```bash
# With root:
sudo apt install build-essential cmake qt6-base-dev libsqlite3-dev libssl-dev \
  nlohmann-json3-dev libspdlog-dev libfmt-dev libgtest-dev
cmake --preset default && cmake --build --preset default -j4 && ctest --preset default

# Without root (Qt 6 runtime already installed):
scripts/build/bootstrap_deps.sh
cmake --preset local && cmake --build --preset local -j4 && ctest --preset local

./build/local/sentinel            # first run asks you to create the administrator
```

## Try it in two minutes
1. Start the application and create the administrator.
2. **Threat Intelligence > Import CSV**: `data/sample_iocs/sample_iocs.csv`.
3. **Live Monitoring > Generate test data > mixed**.
4. Open **Alerts**, select one, create an incident, then try **AI Assistant**.
5. For anomaly detection: generate `baseline`, then **Threat Detection > Train**, generate
   `portscan`, then **Run anomaly detection**.

Synthetic data is labelled as synthetic throughout.

## Architecture
`sentinel_core` (no Qt) holds all logic; the desktop app and CLI are front ends.
See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Screenshots
Generate them from the current build:
```bash
mkdir -p docs/screenshots
QT_QPA_PLATFORM=offscreen SENTINEL_SCREENSHOT_DIR=$PWD/docs/screenshots ./build/local/tests/sentinel_ui_tests
```

## Known limitations
- Only Linux has been built and run. Engine sources pass a MinGW syntax check for Windows;
  nothing has been linked or run there, and the Qt interface was not checked.
- The anomaly model has only been checked on synthetic data (precision 0.50, recall 1.0,
  false-positive rate 0.05). Real-world accuracy is unknown.
- AI: tested with a 1.5B local model, which miscounted and produced weak hypotheses. Cited event
  ids are verified; the wording is not. No cloud provider has been called.
- The default build does not encrypt the database (see the `encrypted` preset).
- The audit chain detects edits but not removal of the newest rows, and someone with write access
  to the file can rebuild it.
- Detection windows live in memory and restart empty.
- A single local process is assumed; there is no server, agent fleet or multi-user network mode.
- Measured ingest is about 2,200 events per second. Dashboard queries scan the event table.
- Not implemented: ONNX Runtime and mlpack (the models are native C++ and no external model
  exists to load), llama.cpp linked into the application (use it as a local server).

## Roadmap
Windows build and CI; background service separate from the UI; labelled-data evaluation;
more parsers (auditd, web server logs); database key management.
