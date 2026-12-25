#pragma once
#include <gtest/gtest.h>

#include <filesystem>
#include <fstream>

#include "sentinel/core/service.hpp"
#include "sentinel/events/parser.hpp"

namespace testing_support {

/// A fresh directory removed at the end of the test.
struct TempDir {
    std::filesystem::path path = std::filesystem::temp_directory_path() / ("sentinel-test-" + sentinel::random_hex(8));
    TempDir() { std::filesystem::create_directories(path); }
    ~TempDir() {
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
    }
    std::string file(const std::string& name) const { return (path / name).string(); }
};

inline void write(const std::string& path, const std::string& text, bool append = false) {
    std::ofstream out(path, append ? std::ios::app : std::ios::trunc);
    out << text;
}

inline sentinel::Session admin(sentinel::SentinelService& s) {
    s.auth().create_first_admin("admin", "correct-horse-battery");
    return *s.auth().login("admin", "correct-horse-battery");
}

/// A normalised event at `offset_s` seconds after a fixed working-hours instant.
inline sentinel::Event make_event(const std::string& action, int offset_s, const std::string& ip = "203.0.113.9",
                                  const std::string& user = "admin") {
    sentinel::Event e;
    const auto now = sentinel::now_ms();
    const int year = sentinel::local_year(now) - 1;
    e.timestamp = sentinel::from_local(year, 6, 10, 10, 0, 0) + offset_s * 1000LL;
    e.source = "test";
    e.host = "web01";
    e.action = action;
    e.src_ip = ip;
    e.user = user;
    e.fingerprint = sentinel::random_hex(16);
    sentinel::normalize(e);
    return e;
}

}  // namespace testing_support
