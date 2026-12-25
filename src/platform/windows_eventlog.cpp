// Windows Event Log adapter. It has NOT been compiled or tested: no Windows toolchain was available.
#ifdef _WIN32
#include <windows.h>
#include <winevt.h>

#include <vector>

#include "sentinel/collectors/collector.hpp"

namespace sentinel {
namespace {

std::wstring widen(const std::string& s) { return std::wstring(s.begin(), s.end()); }

std::string narrow(const std::wstring& w) {
    const int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    std::string out(static_cast<std::size_t>(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), out.data(), n, nullptr, nullptr);
    return out;
}

/// Extracts the text of <tag ...>text</tag> or <Data Name='name'>text</Data>.
std::string between(const std::string& xml, const std::string& open, const std::string& close) {
    const auto a = xml.find(open);
    if (a == std::string::npos) return "";
    const auto b = xml.find('>', a + open.size() - 1);
    const auto c = xml.find(close, b);
    if (b == std::string::npos || c == std::string::npos) return "";
    return xml.substr(b + 1, c - b - 1);
}

}  // namespace

WindowsEventCollector::WindowsEventCollector(std::string channel, const std::string& checkpoint)
    : channel_(std::move(channel)) {
    status_.name = "windows:" + channel_;
    try {
        if (!checkpoint.empty()) last_record_ = std::stoull(checkpoint);
    } catch (const std::exception&) {
    }
}

std::string WindowsEventCollector::checkpoint() const { return std::to_string(last_record_); }

std::vector<RawRecord> WindowsEventCollector::poll(std::size_t max) {
    std::vector<RawRecord> out;
    status_.last_poll = now_ms();
    const std::wstring query = L"*[System[EventRecordID>" + std::to_wstring(last_record_) + L"]]";
    EVT_HANDLE results = EvtQuery(nullptr, widen(channel_).c_str(), query.c_str(), EvtQueryChannelPath);
    if (!results) {
        status_.state = "error";
        status_.detail = "cannot query channel (error " + std::to_string(GetLastError()) + ")";
        return out;
    }
    EVT_HANDLE event = nullptr;
    DWORD returned = 0;
    while (out.size() < max && EvtNext(results, 1, &event, 1000, 0, &returned)) {
        DWORD used = 0, props = 0;
        EvtRender(nullptr, event, EvtRenderEventXml, 0, nullptr, &used, &props);
        std::vector<wchar_t> buf(used / sizeof(wchar_t) + 1);
        if (EvtRender(nullptr, event, EvtRenderEventXml, used, buf.data(), &used, &props)) {
            const std::string xml = narrow(buf.data());
            const std::string record = between(xml, "<EventRecordID", "</EventRecordID>");
            if (!record.empty()) last_record_ = std::stoull(record);
            nlohmann::json j{{"EventID", between(xml, "<EventID", "</EventID>")},
                             {"Computer", between(xml, "<Computer", "</Computer>")}};
            const auto t = xml.find("SystemTime='");
            if (t != std::string::npos) j["TimeCreated"] = xml.substr(t + 12, xml.find('\'', t + 12) - t - 12);
            for (const char* name : {"TargetUserName", "SubjectUserName", "IpAddress", "NewProcessName", "CommandLine"}) {
                const std::string v = between(xml, std::string("<Data Name='") + name + "'", "</Data>");
                if (!v.empty()) j[name] = v;
            }
            out.push_back({j.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace),
                           channel_ + ':' + record});
        }
        EvtClose(event);
    }
    EvtClose(results);
    status_.state = "ok";
    status_.detail.clear();
    status_.records += out.size();
    return out;
}

}  // namespace sentinel
#endif
