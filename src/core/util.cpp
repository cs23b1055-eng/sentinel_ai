#include "sentinel/core/util.hpp"

#include <openssl/evp.h>
#include <openssl/rand.h>

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <ctime>
#include <stdexcept>

namespace sentinel {
namespace {

std::tm local_tm(TimeMs t) {
    const std::time_t secs = static_cast<std::time_t>(t / 1000);
    std::tm out{};
#ifdef _WIN32
    localtime_s(&out, &secs);
#else
    localtime_r(&secs, &out);
#endif
    return out;
}

std::string hex(const unsigned char* p, std::size_t n) {
    static const char* digits = "0123456789abcdef";
    std::string out(n * 2, '0');
    for (std::size_t i = 0; i < n; ++i) {
        out[2 * i] = digits[p[i] >> 4];
        out[2 * i + 1] = digits[p[i] & 15];
    }
    return out;
}

}  // namespace

std::string to_string(Severity s) {
    switch (s) {
        case Severity::Informational: return "Informational";
        case Severity::Low: return "Low";
        case Severity::Medium: return "Medium";
        case Severity::High: return "High";
        case Severity::Critical: return "Critical";
    }
    return "Informational";
}

Severity severity_from_string(std::string_view s) {
    const std::string l = to_lower(s);
    if (l == "critical") return Severity::Critical;
    if (l == "high") return Severity::High;
    if (l == "medium") return Severity::Medium;
    if (l == "low") return Severity::Low;
    return Severity::Informational;
}

Severity severity_from_score(int score) {
    if (score >= 80) return Severity::Critical;
    if (score >= 60) return Severity::High;
    if (score >= 40) return Severity::Medium;
    if (score >= 20) return Severity::Low;
    return Severity::Informational;
}

TimeMs now_ms() {
    using namespace std::chrono;
    return duration_cast<milliseconds>(system_clock::now().time_since_epoch()).count();
}

std::string format_time(TimeMs t) {
    if (t <= 0) return "";
    const std::tm tm = local_tm(t);
    char buf[32];
    std::strftime(buf, sizeof buf, "%Y-%m-%d %H:%M:%S", &tm);
    return buf;
}

TimeMs from_local(int year, int month, int day, int hour, int minute, int second) {
    std::tm tm{};
    tm.tm_year = year - 1900;
    tm.tm_mon = month - 1;
    tm.tm_mday = day;
    tm.tm_hour = hour;
    tm.tm_min = minute;
    tm.tm_sec = second;
    tm.tm_isdst = -1;
    return static_cast<TimeMs>(std::mktime(&tm)) * 1000;
}

std::optional<TimeMs> parse_iso8601(std::string_view s) {
    const std::string str(s);
    int y = 0, mo = 0, d = 0, h = 0, mi = 0, se = 0, used = 0;
    char sep = 0;
    if (std::sscanf(str.c_str(), "%4d-%2d-%2d%c%2d:%2d:%2d%n", &y, &mo, &d, &sep, &h, &mi, &se, &used) != 7)
        return std::nullopt;
    if ((sep != 'T' && sep != ' ') || mo < 1 || mo > 12 || d < 1 || d > 31 || h < 0 || h > 23 || mi < 0 ||
        mi > 59 || se < 0 || se > 60 || y < 1970)
        return std::nullopt;
    std::size_t pos = static_cast<std::size_t>(used);
    int millis = 0;
    if (pos < str.size() && str[pos] == '.') {
        ++pos;
        int scale = 100;
        while (pos < str.size() && str[pos] >= '0' && str[pos] <= '9') {
            millis += (str[pos++] - '0') * scale;
            scale /= 10;
        }
    }
    if (pos >= str.size()) return from_local(y, mo, d, h, mi, se) + millis;  // no zone: local time

    int offset_min = 0;
    if (str[pos] == '+' || str[pos] == '-') {
        int oh = 0, om = 0;
        if (std::sscanf(str.c_str() + pos + 1, "%2d:%2d", &oh, &om) < 1) return std::nullopt;
        offset_min = (str[pos] == '-' ? -1 : 1) * (oh * 60 + om);
    } else if (str[pos] != 'Z') {
        return std::nullopt;
    }
    const std::chrono::year_month_day ymd{std::chrono::year{y}, std::chrono::month{static_cast<unsigned>(mo)},
                                          std::chrono::day{static_cast<unsigned>(d)}};
    if (!ymd.ok()) return std::nullopt;
    const auto days = std::chrono::sys_days{ymd}.time_since_epoch().count();
    const TimeMs secs = static_cast<TimeMs>(days) * 86400 + h * 3600 + mi * 60 + se - offset_min * 60;
    return secs * 1000 + millis;
}

int local_hour(TimeMs t) { return local_tm(t).tm_hour; }
int local_year(TimeMs t) { return local_tm(t).tm_year + 1900; }

std::string random_hex(std::size_t bytes) {
    std::vector<unsigned char> buf(bytes);
    if (RAND_bytes(buf.data(), static_cast<int>(buf.size())) != 1)
        throw std::runtime_error("secure random generator failed");
    return hex(buf.data(), buf.size());
}

std::string sha256_hex(std::string_view data) {
    unsigned char md[EVP_MAX_MD_SIZE];
    unsigned int len = 0;
    if (EVP_Digest(data.data(), data.size(), md, &len, EVP_sha256(), nullptr) != 1)
        throw std::runtime_error("SHA-256 failed");
    return hex(md, len);
}

std::string to_lower(std::string_view s) {
    std::string out(s);
    std::transform(out.begin(), out.end(), out.begin(),
                   [](unsigned char c) { return c < 128 ? static_cast<char>(std::tolower(c)) : static_cast<char>(c); });
    return out;
}

std::string trim(std::string_view s) {
    const auto first = s.find_first_not_of(" \t\r\n");
    if (first == std::string_view::npos) return "";
    return std::string(s.substr(first, s.find_last_not_of(" \t\r\n") - first + 1));
}

std::vector<std::string> split(std::string_view s, char sep) {
    std::vector<std::string> out;
    std::size_t start = 0;
    while (true) {
        const auto pos = s.find(sep, start);
        out.emplace_back(s.substr(start, pos == std::string_view::npos ? pos : pos - start));
        if (pos == std::string_view::npos) return out;
        start = pos + 1;
    }
}

std::string sanitize(std::string_view s, std::size_t max_len) {
    std::string out;
    out.reserve(std::min(s.size(), max_len));
    for (std::size_t i = 0; i < s.size() && out.size() < max_len;) {
        const auto c = static_cast<unsigned char>(s[i]);
        if (c < 0x80) {
            out += (c < 0x20 || c == 0x7f) ? ' ' : static_cast<char>(c);
            ++i;
            continue;
        }
        const std::size_t n = (c >= 0xc2 && c <= 0xdf) ? 2 : (c >= 0xe0 && c <= 0xef) ? 3
                              : (c >= 0xf0 && c <= 0xf4) ? 4 : 0;
        bool ok = n != 0 && i + n <= s.size();
        for (std::size_t k = 1; ok && k < n; ++k)
            ok = (static_cast<unsigned char>(s[i + k]) & 0xc0) == 0x80;
        if (ok) {  // reject overlong forms and surrogates
            const auto c1 = static_cast<unsigned char>(s[i + 1]);
            ok = !(c == 0xe0 && c1 < 0xa0) && !(c == 0xed && c1 > 0x9f) && !(c == 0xf0 && c1 < 0x90) &&
                 !(c == 0xf4 && c1 > 0x8f);
        }
        if (!ok) {
            out += '?';
            ++i;
        } else {
            if (out.size() + n > max_len) break;
            out.append(s.substr(i, n));
            i += n;
        }
    }
    return out;
}

}  // namespace sentinel
