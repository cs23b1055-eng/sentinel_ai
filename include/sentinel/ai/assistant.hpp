#pragma once
#include <nlohmann/json.hpp>

#include <map>
#include <string>
#include <vector>

#include "sentinel/database/store.hpp"

namespace sentinel {

struct AiConfig {
    std::string provider = "offline";  ///< offline, anthropic, openai (compatible, e.g. llama.cpp), ollama
    std::string endpoint;              ///< empty = provider default
    std::string model;                 ///< empty = provider default
    bool allow_external = false;       ///< consent to send evidence to a non-local host
};

struct HttpRequest {
    std::string url;
    std::map<std::string, std::string> headers;
    std::string body;
};

struct Finding {
    std::string text;
    std::vector<std::string> evidence_ids;
};

struct Analysis {
    std::string summary;
    std::vector<Finding> observations;  ///< facts, each citing supplied evidence
    std::vector<Finding> hypotheses;    ///< interpretations, not established
    std::vector<std::string> recommendations;
    std::string limitations;
    std::string producer;  ///< who wrote it, shown to the analyst
    int rejected_observations = 0;  ///< claims dropped for citing nothing real
    bool ai_generated = false;
};

struct Evidence {
    nlohmann::json document;
    std::vector<std::string> ids;
};

/// Serialises an alert and its events. All log-derived strings are sanitised and capped.
Evidence build_evidence(const Alert& alert, const std::vector<Event>& events, std::size_t max_events = 40);
std::string system_prompt();
std::string user_prompt(const Evidence& evidence, const std::string& question);

bool is_local_url(const std::string& url);
/// Builds the provider request. Throws if the configuration is unusable or consent is missing.
/// `api_key` comes from the environment and is never stored.
HttpRequest build_request(const AiConfig& cfg, const std::string& system, const std::string& user, const std::string& api_key);
/// Extracts the model text from a provider response. Throws on errors, refusals and truncation.
std::string response_text(const AiConfig& cfg, int http_status, const std::string& body);
/// Validates model output against the schema and the evidence that was actually supplied.
Analysis parse_analysis(const std::string& text, const Evidence& evidence);
/// Deterministic explanation built only from stored data; used when no model is available.
Analysis offline_analysis(const Alert& alert, const std::vector<Event>& events);
std::string render_text(const Analysis& a);

}  // namespace sentinel
