#pragma once
#include <cstdint>
#include <cstdio>
#include <memory>
#include <string>
#include <vector>

#include "sentinel/events/event.hpp"

namespace sentinel {

struct RawRecord {
    std::string line;
    std::string origin;  ///< stable position identifier, used to drop re-reads
};

struct CollectorStatus {
    std::string name;
    std::string state = "idle";  ///< idle, ok, error
    std::string detail;
    std::uint64_t records = 0;
    TimeMs last_poll = 0;
};

class ICollector {
public:
    virtual ~ICollector() = default;
    /// Returns at most `max` new records. Problems are reported through status(), not thrown.
    virtual std::vector<RawRecord> poll(std::size_t max) = 0;
    virtual CollectorStatus status() const = 0;
    /// Opaque resume position, persisted by the service.
    virtual std::string checkpoint() const = 0;
};

/// Tails a log file, following rename and truncate rotation.
class FileCollector : public ICollector {
public:
    explicit FileCollector(std::string path, const std::string& checkpoint = {});
    std::vector<RawRecord> poll(std::size_t max) override;
    CollectorStatus status() const override { return status_; }
    std::string checkpoint() const override;
    /// For one-off imports: returns an unterminated last line, which poll() holds back.
    std::vector<RawRecord> take_remainder();

private:
    struct Closer {
        void operator()(std::FILE* f) const { std::fclose(f); }
    };
    bool open();
    std::string path_;
    std::unique_ptr<std::FILE, Closer> file_;
    std::uint64_t inode_ = 0;
    long long offset_ = 0;
    std::string partial_;
    bool skipping_ = false;  ///< discarding the tail of an oversized line
    CollectorStatus status_;
};

/// Reads the systemd journal through journalctl with the current user's permissions.
class JournalCollector : public ICollector {
public:
    explicit JournalCollector(const std::string& cursor = {});
    std::vector<RawRecord> poll(std::size_t max) override;
    CollectorStatus status() const override { return status_; }
    std::string checkpoint() const override { return cursor_; }

private:
    std::string cursor_;
    CollectorStatus status_;
};

#ifdef _WIN32
/// Windows Event Log (Security channel by default). Needs rights to read the channel.
class WindowsEventCollector : public ICollector {
public:
    explicit WindowsEventCollector(std::string channel = "Security", const std::string& checkpoint = {});
    std::vector<RawRecord> poll(std::size_t max) override;
    CollectorStatus status() const override { return status_; }
    std::string checkpoint() const override;

private:
    std::string channel_;
    std::uint64_t last_record_ = 0;
    CollectorStatus status_;
};
#endif

enum class Scenario { Normal, BruteForce, Compromise, PortScan, SuspiciousProcess, Mixed, Baseline };

/// Deterministic test data. Every event is flagged synthetic and uses documentation address ranges.
std::vector<Event> generate_scenario(Scenario s, std::size_t count, unsigned seed, TimeMs end = now_ms());
Scenario scenario_from_string(const std::string& name);  ///< throws on unknown names

}  // namespace sentinel
