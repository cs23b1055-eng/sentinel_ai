#!/usr/bin/env bash
# Unpacks Ubuntu 24.04 development packages into .deps/sysroot without root.
# With root you can instead run:
#   sudo apt install qt6-base-dev libsqlite3-dev libssl-dev nlohmann-json3-dev libspdlog-dev libfmt-dev libgtest-dev ninja-build
# The Qt 6 runtime libraries must already be installed system-wide.
set -euo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"
mkdir -p "$root/.deps/debs" "$root/.deps/sysroot"
cd "$root/.deps/debs"
apt-get download libsqlite3-dev libssl-dev nlohmann-json3-dev libspdlog-dev libfmt-dev \
  libgtest-dev qt6-base-dev qt6-base-dev-tools qmake6 qmake6-bin libqt6printsupport6t64 libqt6test6t64 \
  libsecret-tools libsqlcipher-dev libsqlcipher1
for f in *.deb; do dpkg -x "$f" ../sysroot; done
lib="$root/.deps/sysroot/usr/lib/x86_64-linux-gnu"
# Qt's CMake files expect versioned runtime libraries beside the headers: link the system ones.
for f in /usr/lib/x86_64-linux-gnu/libQt6*.so.* ; do [ -e "$lib/$(basename "$f")" ] || ln -s "$f" "$lib/"; done
# Repoint dev symlinks (libfoo.so) at system runtime libraries.
find "$lib" -maxdepth 1 -xtype l -name '*.so' | while read -r l; do
  base="$(basename "$l")"
  target="$(ls /usr/lib/x86_64-linux-gnu/"$base".* 2>/dev/null | head -1 || true)"
  if [ -n "$target" ]; then ln -sfn "$target" "$l"; fi
done
echo "Dependencies ready. Build with: cmake --preset local && cmake --build --preset local -j4"
