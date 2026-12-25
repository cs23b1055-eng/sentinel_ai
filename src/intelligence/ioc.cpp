#include "sentinel/intelligence/ioc.hpp"

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#endif

#include <algorithm>
#include <map>
#include <sstream>

namespace sentinel {

std::optional<std::string> canonical_indicator(const std::string& type, const std::string& value) {
    std::string v = to_lower(trim(value));
    if (v.empty() || v.size() > 253) return std::nullopt;
    if (type == "ipv4" || type == "ipv6") {
        const int family = type == "ipv4" ? AF_INET : AF_INET6;
        unsigned char bin[16];
        char text[64];
        if (inet_pton(family, v.c_str(), bin) != 1 || !inet_ntop(family, bin, text, sizeof text)) return std::nullopt;
        return std::string(text);
    }
    if (type == "domain") {
        while (!v.empty() && v.back() == '.') v.pop_back();
        const bool chars = std::all_of(v.begin(), v.end(), [](unsigned char c) {
            return std::isalnum(c) || c == '-' || c == '.' || c == '_';
        });
        // A bare label such as "com" would match far too much.
        if (!chars || v.find('.') == std::string::npos || v.front() == '.') return std::nullopt;
        return v;
    }
    const std::size_t len = type == "md5" ? 32 : type == "sha1" ? 40 : type == "sha256" ? 64 : 0;
    if (len == 0 || v.size() != len || v.find_first_not_of("0123456789abcdef") != std::string::npos)
        return std::nullopt;
    return v;
}

std::vector<Indicator> parse_indicator_csv(const std::string& text, std::vector<std::string>& errors) {
    std::vector<Indicator> out;
    std::istringstream in(text);
    std::string line;
    int number = 0;
    while (std::getline(in, line)) {
        ++number;
        line = trim(line);
        if (line.empty() || line.front() == '#' || line.rfind("type,", 0) == 0) continue;
        const auto f = split(line, ',');
        const auto fail = [&](const std::string& why) {
            errors.push_back("line " + std::to_string(number) + ": " + why);
        };
        if (f.size() < 5) {
            fail("expected at least 5 columns");
            continue;
        }
        Indicator i;
        i.type = to_lower(trim(f[0]));
        const auto value = canonical_indicator(i.type, f[1]);
        if (!value) {
            fail("invalid value for type '" + sanitize(i.type, 20) + "'");
            continue;
        }
        i.value = *value;
        i.reputation = to_lower(trim(f[2]));
        if (i.reputation != "malicious" && i.reputation != "suspicious" && i.reputation != "benign") {
            fail("reputation must be malicious, suspicious or benign");
            continue;
        }
        const std::string conf = trim(f[3]);
        if (conf.empty() || conf.size() > 3 || conf.find_first_not_of("0123456789") != std::string::npos ||
            std::stoi(conf) > 100) {
            fail("confidence must be 0-100");
            continue;
        }
        i.confidence = std::stoi(conf);
        i.source = sanitize(trim(f[4]), 128);
        if (f.size() > 5 && !trim(f[5]).empty()) {
            const std::string when = trim(f[5]);
            const auto t = parse_iso8601(when.size() == 10 ? when + "T00:00:00Z" : when);
            if (!t) {
                fail("bad expiry date");
                continue;
            }
            i.expires = *t;
        }
        if (f.size() > 6) i.description = sanitize(trim(f[6]), 512);
        out.push_back(std::move(i));
    }
    return out;
}

std::vector<Indicator> parse_feed(const std::string& text, const std::string& source, std::vector<std::string>& errors) {
    std::istringstream probe(text);
    std::string line;
    while (std::getline(probe, line)) {
        line = trim(line);
        if (line.empty() || line.front() == '#') continue;
        if (line.find(',') != std::string::npos) return parse_indicator_csv(text, errors);
        break;
    }
    std::vector<Indicator> out;
    std::istringstream in(text);
    int number = 0;
    while (std::getline(in, line) && out.size() < 100000) {
        ++number;
        line = trim(line);
        if (line.empty() || line.front() == '#' || line.front() == ';') continue;
        line = line.substr(0, line.find_first_of(" \t#;"));
        bool found = false;
        for (const char* type : {"ipv4", "ipv6", "md5", "sha1", "sha256", "domain"}) {
            // "1.2.3" must not fall through to being read as a domain name.
            if (std::string(type) == "domain" && line.find_first_not_of("0123456789.") == std::string::npos) continue;
            const auto value = canonical_indicator(type, line);
            if (!value) continue;
            Indicator i;
            i.type = type;
            i.value = *value;
            i.source = sanitize(source, 128);
            i.description = "from feed";
            out.push_back(std::move(i));
            found = true;
            break;
        }
        if (!found) errors.push_back("line " + std::to_string(number) + ": not an address, domain or hash");
    }
    return out;
}

std::string mitre_name(const std::string& id) {
    static const std::map<std::string, std::string> names{
        {"T1110", "Brute Force"},
        {"T1110.001", "Brute Force: Password Guessing"},
        {"T1078", "Valid Accounts"},
        {"T1083", "File and Directory Discovery"},
        {"T1046", "Network Service Discovery"},
        {"T1059", "Command and Scripting Interpreter"},
        {"T1071", "Application Layer Protocol"},
    };
    const auto it = names.find(id);
    return it == names.end() ? "" : it->second;
}

IocMatcher::IocMatcher(const std::vector<Indicator>& indicators) {
    for (const auto& i : indicators) by_value_.insert_or_assign(i.value, i);
}

const Indicator* IocMatcher::find(const std::string& key, TimeMs at) const {
    const auto it = by_value_.find(key);
    if (it == by_value_.end()) return nullptr;
    const Indicator& i = it->second;
    if (i.reputation == "benign" || (i.expires != 0 && at >= i.expires)) return nullptr;
    return &i;
}

const Indicator* IocMatcher::match_ip(const std::string& ip, TimeMs at) const {
    if (ip.empty()) return nullptr;
    const std::string type = ip.find(':') == std::string::npos ? "ipv4" : "ipv6";
    const auto c = canonical_indicator(type, ip);
    return c ? find(*c, at) : nullptr;
}

const Indicator* IocMatcher::match_domain(const std::string& domain, TimeMs at) const {
    std::string d = domain;
    while (d.find('.') != std::string::npos) {
        if (const Indicator* i = find(d, at); i && i->type == "domain") return i;
        d.erase(0, d.find('.') + 1);
    }
    return nullptr;
}

const Indicator* IocMatcher::match_hash(const std::string& hash, TimeMs at) const {
    return hash.empty() ? nullptr : find(hash, at);
}

}  // namespace sentinel
