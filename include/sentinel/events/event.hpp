#pragma once
#include <nlohmann/json.hpp>

#include <optional>
#include <string>

#include "sentinel/core/util.hpp"

namespace sentinel {

/// Normalised security event. Every collector and parser produces this shape.
struct Event {
    std::string id;
    TimeMs timestamp = 0;
    std::string source;    ///< collector name
    std::string host;      ///< affected asset
    std::string category;  ///< authentication, access, network, process, file, system, application
    std::string action;    ///< login_failure, login_success, access_denied, connection, ...
    Severity severity = Severity::Informational;
    std::string user;
    std::string src_ip;
    std::string dst_ip;
    int dst_port = 0;
    std::string process;
    std::string command;
    std::string domain;
    std::string file_hash;
    std::string message;
    std::string raw;
    bool synthetic = false;  ///< true for generated test data
    std::string fingerprint;  ///< used for deduplication
};

nlohmann::json to_json(const Event& e);
/// Strict conversion: throws std::invalid_argument on wrong types or a bad timestamp.
Event event_from_json(const nlohmann::json& j);
/// Lower-cases identifiers, strips control characters, fills id/category/fingerprint.
void normalize(Event& e);
/// Returns a description of the problem, or nullopt if the event is acceptable.
std::optional<std::string> validate(const Event& e);
bool is_ip_address(const std::string& s);

}  // namespace sentinel
