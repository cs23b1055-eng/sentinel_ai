#include "sentinel/events/event.hpp"

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#endif

#include <stdexcept>

namespace sentinel {

bool is_ip_address(const std::string& s) {
    unsigned char buf[16];
    return inet_pton(AF_INET, s.c_str(), buf) == 1 || inet_pton(AF_INET6, s.c_str(), buf) == 1;
}

nlohmann::json to_json(const Event& e) {
    nlohmann::json j{{"id", e.id},           {"timestamp", e.timestamp}, {"source", e.source},
                     {"host", e.host},       {"category", e.category},   {"action", e.action},
                     {"severity", to_string(e.severity)}};
    const auto put = [&j](const char* k, const std::string& v) {
        if (!v.empty()) j[k] = v;
    };
    put("user", e.user);
    put("src_ip", e.src_ip);
    put("dst_ip", e.dst_ip);
    put("process", e.process);
    put("command", e.command);
    put("domain", e.domain);
    put("file_hash", e.file_hash);
    put("message", e.message);
    if (e.dst_port) j["dst_port"] = e.dst_port;
    if (e.synthetic) j["synthetic"] = true;
    return j;
}

Event event_from_json(const nlohmann::json& j) {
    if (!j.is_object()) throw std::invalid_argument("event is not a JSON object");
    const auto str = [&j](const char* k) -> std::string {
        const auto it = j.find(k);
        if (it == j.end() || it->is_null()) return "";
        if (!it->is_string()) throw std::invalid_argument(std::string("field '") + k + "' must be a string");
        return it->get<std::string>();
    };
    Event e;
    e.id = str("id");
    const auto ts = j.find("timestamp");
    if (ts != j.end() && ts->is_number_integer()) {
        e.timestamp = ts->get<TimeMs>();
    } else if (ts != j.end() && ts->is_string()) {
        const auto parsed = parse_iso8601(ts->get<std::string>());
        if (!parsed) throw std::invalid_argument("unparseable timestamp");
        e.timestamp = *parsed;
    } else {
        throw std::invalid_argument("missing timestamp");
    }
    e.source = str("source");
    e.host = str("host");
    e.category = str("category");
    e.action = str("action");
    e.severity = severity_from_string(str("severity"));
    e.user = str("user");
    e.src_ip = str("src_ip");
    e.dst_ip = str("dst_ip");
    e.process = str("process");
    e.command = str("command");
    e.domain = str("domain");
    e.file_hash = str("file_hash");
    e.message = str("message");
    if (const auto p = j.find("dst_port"); p != j.end()) {
        if (!p->is_number_integer()) throw std::invalid_argument("dst_port must be an integer");
        e.dst_port = p->get<int>();
    }
    if (const auto s = j.find("synthetic"); s != j.end() && s->is_boolean()) e.synthetic = s->get<bool>();
    return e;
}

void normalize(Event& e) {
    e.source = sanitize(e.source, 128);
    e.host = to_lower(sanitize(trim(e.host), 255));
    e.action = to_lower(sanitize(trim(e.action), 64));
    e.category = to_lower(sanitize(trim(e.category), 64));
    e.user = sanitize(trim(e.user), 128);
    e.src_ip = to_lower(sanitize(trim(e.src_ip), 64));
    e.dst_ip = to_lower(sanitize(trim(e.dst_ip), 64));
    // IPv4-mapped IPv6 addresses are the same host as their IPv4 form.
    for (std::string* ip : {&e.src_ip, &e.dst_ip})
        if (ip->rfind("::ffff:", 0) == 0 && ip->find('.') != std::string::npos) ip->erase(0, 7);
    e.process = sanitize(e.process, 256);
    e.command = sanitize(e.command, 2048);
    e.domain = to_lower(sanitize(trim(e.domain), 253));
    while (!e.domain.empty() && e.domain.back() == '.') e.domain.pop_back();
    e.file_hash = to_lower(sanitize(trim(e.file_hash), 128));
    e.message = sanitize(e.message, 2048);
    e.raw = sanitize(e.raw, 4096);
    if (e.action.empty()) e.action = "other";
    if (e.category.empty()) {
        const std::string& a = e.action;
        e.category = a.rfind("login", 0) == 0 || a == "auth_failure" ? "authentication"
                     : a == "access_denied"                          ? "access"
                     : a == "connection" || a == "dns_query"         ? "network"
                     : a == "process_start"                          ? "process"
                     : a == "file_hash"                              ? "file"
                                                                     : "system";
    }
    if (e.severity == Severity::Informational && (e.action == "login_failure" || e.action == "access_denied"))
        e.severity = Severity::Low;
    if (e.fingerprint.empty()) e.fingerprint = sha256_hex(to_json(e).dump());
    if (e.id.empty()) e.id = "evt-" + random_hex(8);
    else e.id = sanitize(e.id, 64);
}

std::optional<std::string> validate(const Event& e) {
    constexpr TimeMs kFutureSlack = 24LL * 3600 * 1000;
    if (e.timestamp <= 0) return "timestamp missing or before 1970";
    if (e.timestamp > now_ms() + kFutureSlack) return "timestamp is more than a day in the future";
    if (e.source.empty()) return "source is empty";
    if (!e.src_ip.empty() && !is_ip_address(e.src_ip)) return "src_ip is not an IP address";
    if (!e.dst_ip.empty() && !is_ip_address(e.dst_ip)) return "dst_ip is not an IP address";
    if (e.dst_port < 0 || e.dst_port > 65535) return "dst_port out of range";
    return std::nullopt;
}

}  // namespace sentinel
