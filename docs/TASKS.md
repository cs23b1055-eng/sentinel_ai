# Tasks

Updated 2026-12-19. Verification: `ctest` passes on the `local`, `asan` and `encrypted` presets.
The `ui` entry runs offscreen GUI tests, including button-and-dialog workflows.

| ID | Task | Status | Tests or evidence | Missing |
|---|---|---|---|---|
| M0 | Inspect and plan | COMPLETED | docs/ | |
| M1 | Foundation | COMPLETED | builds without warnings | |
| M2 | Event engine | COMPLETED | Parser.* | |
| M3 | Collectors | COMPLETED | FileCollector.*, Integration.*; real auth.log and journal | |
| M3w | Windows Event Log | BLOCKED | MinGW syntax check only | a Windows machine |
| M4 | Detection and scoring | COMPLETED | Detection.*, Scoring.* | |
| M5 | Database, optional encryption | COMPLETED | Scenario.F, Security.*, encrypted preset | |
| M6 | Desktop interface | COMPLETED | Ui.*, UiWorkflow.*; window opens on Wayland and X11 | human usability review |
| M7 | Anomaly detection, tree, clusters | COMPLETED | Anomaly.*, DecisionTree.*, Scenario.C | labelled real data |
| M8 | Threat intelligence and feeds | COMPLETED | Indicators.*, UiWorkflow | real public feed downloaded and imported |
| M9 | AI assistant | COMPLETED | Ai.*, Ui.RealLocalModel | cloud provider untested |
| M10 | Incidents and reports | COMPLETED | Scenario.E, UiWorkflow (PDF) | |
| M11 | Security hardening | COMPLETED | Security.*, real keyring | independent review, fuzzing |
| M12 | Integration | COMPLETED | Integration.*, Scenario.* | |
| M13 | Packaging | TESTING | extracted .deb starts; per-user install | `sudo apt install`; Windows BLOCKED |
| M14 | Final verification | IN PROGRESS | clean-clone build | M3w, M13 |
