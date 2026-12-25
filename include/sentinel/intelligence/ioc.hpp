#pragma once
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

#include "sentinel/core/util.hpp"

namespace sentinel {

struct Indicator {
    std::string type;  ///< ipv4, ipv6, domain, md5, sha1, sha256
    std::string value;
    std::string reputation = "malicious";  ///< malicious, suspicious, benign
    std::string source;
    int confidence = 50;  ///< 0-100
    TimeMs expires = 0;   ///< 0 = never
    TimeMs last_seen = 0;
    std::string description;
};

/// Canonical form of an indicator value, or nullopt if it is not valid for `type`.
std::optional<std::string> canonical_indicator(const std::string& type, const std::string& value);
/// Reads "type,value,reputation,confidence,source,expires,description" rows.
std::vector<Indicator> parse_indicator_csv(const std::string& text, std::vector<std::string>& errors);
/// Reads a feed with one address, domain or hash per line (the common block-list format).
/// The type is inferred. Also accepts the CSV format above.
std::vector<Indicator> parse_feed(const std::string& text, const std::string& source, std::vector<std::string>& errors);
std::string mitre_name(const std::string& technique_id);

class IocMatcher {
public:
    IocMatcher() = default;
    explicit IocMatcher(const std::vector<Indicator>& indicators);
    /// Expired and benign indicators never match.
    const Indicator* match_ip(const std::string& ip, TimeMs at) const;
    const Indicator* match_domain(const std::string& domain, TimeMs at) const;  ///< includes subdomains
    const Indicator* match_hash(const std::string& hash, TimeMs at) const;

private:
    const Indicator* find(const std::string& key, TimeMs at) const;
    std::unordered_map<std::string, Indicator> by_value_;
};

/// Extension point for external feeds. Implementations must only download indicators;
/// they must never send organisational log data anywhere.
class IIntelProvider {
public:
    virtual ~IIntelProvider() = default;
    virtual std::string name() const = 0;
    virtual std::vector<Indicator> fetch() = 0;
};

}  // namespace sentinel
