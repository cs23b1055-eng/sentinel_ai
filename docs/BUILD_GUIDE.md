# Build guide

## Linux
See the README for both dependency methods. Presets: `default` (system packages), `local`
(`.deps/` from `scripts/build/bootstrap_deps.sh`), `asan` (local plus sanitizers).
Options: `SENTINEL_BUILD_GUI`, `SENTINEL_BUILD_TESTS`, `SENTINEL_SANITIZE`.

## Packaging
```bash
cd build/local && cpack            # sentinelai-0.1.0-Linux.deb and .tar.gz
sudo apt install ./sentinelai-0.1.0-Linux.deb
```

## Windows (unverified)
Nothing has been built on Windows. Expected route: MSVC 2022, Qt 6 and vcpkg
(`sqlite3 openssl nlohmann-json spdlog fmt gtest`), pass the vcpkg toolchain file, then
`cpack` (ZIP, or NSIS if installed) after running `windeployqt`. Expect compile fixes.
The file collector uses `stat` inode numbers, which Windows does not provide, so rename
rotation will need work there.
