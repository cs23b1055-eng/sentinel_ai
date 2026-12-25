# Development plan

## Environment found at the start (2026-12-19)
Ubuntu 24.04, GCC 13.3, CMake 3.28, Qt 6.4.2 runtime only, no development headers, no Ninja or
clang, sudo needs a password, Ollama installed but not running. The directory was empty.
Development packages were unpacked into `.deps/` without root.

## Milestones
Status and evidence are in [TASKS.md](TASKS.md). Milestones were built bottom-up
(core, persistence, detection, then interface), so tests were written after the modules they
cover rather than milestone by milestone.

## Next work, in order
1. Human usability review of the interface.
2. Measure false positives on a longer period of authorised real logs.
3. Build and test on Windows; add CI.
4. Install the `.deb` on a clean machine.
