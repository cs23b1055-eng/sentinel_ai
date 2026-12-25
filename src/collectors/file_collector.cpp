#include <sys/stat.h>

#include <cerrno>
#include <cstring>

#include "sentinel/collectors/collector.hpp"

namespace sentinel {
namespace {
constexpr std::size_t kMaxLine = 16 * 1024;

bool stat_path(const std::string& path, std::uint64_t& inode, long long& size, bool& regular) {
    struct stat st{};
    if (::stat(path.c_str(), &st) != 0) return false;
    inode = static_cast<std::uint64_t>(st.st_ino);
    size = static_cast<long long>(st.st_size);
    regular = (st.st_mode & S_IFMT) == S_IFREG;
    return true;
}
}  // namespace

FileCollector::FileCollector(std::string path, const std::string& checkpoint) : path_(std::move(path)) {
    status_.name = path_;
    const auto colon = checkpoint.find(':');
    if (colon != std::string::npos) {
        try {
            inode_ = std::stoull(checkpoint.substr(0, colon));
            offset_ = std::stoll(checkpoint.substr(colon + 1));
        } catch (const std::exception&) {
            inode_ = 0;
            offset_ = 0;
        }
    }
}

std::string FileCollector::checkpoint() const { return std::to_string(inode_) + ':' + std::to_string(offset_); }

bool FileCollector::open() {
    std::uint64_t inode = 0;
    long long size = 0;
    bool regular = false;
    if (stat_path(path_, inode, size, regular) && !regular) {
        status_.state = "error";
        status_.detail = "not a regular file";
        return false;
    }
    file_.reset(std::fopen(path_.c_str(), "rb"));
    if (!file_) {
        status_.state = "error";
        status_.detail = std::string("cannot open: ") + std::strerror(errno);
        return false;
    }
    if (inode != inode_ || size < offset_) offset_ = 0;  // different file, or truncated
    inode_ = inode;
    return true;
}

std::vector<RawRecord> FileCollector::poll(std::size_t max) {
    std::vector<RawRecord> out;
    status_.last_poll = now_ms();
    if (!file_ && !open()) return out;

    std::uint64_t path_inode = 0;
    long long path_size = 0;
    bool regular = false;
    const bool exists = stat_path(path_, path_inode, path_size, regular);
    // Truncated in place (copytruncate rotation).
    if (exists && path_inode == inode_ && path_size < offset_) {
        offset_ = 0;
        skipping_ = false;
    }
    std::clearerr(file_.get());
#ifdef _WIN32
    _fseeki64(file_.get(), offset_, SEEK_SET);
#else
    fseeko(file_.get(), static_cast<off_t>(offset_), SEEK_SET);
#endif

    std::string line;
    long long consumed = offset_;
    int c = 0;
    while (out.size() < max && (c = std::fgetc(file_.get())) != EOF) {
        ++consumed;
        if (c == '\n') {
            if (!skipping_ && !line.empty())
                out.push_back({line, path_ + ':' + std::to_string(inode_) + ':' + std::to_string(offset_)});
            line.clear();
            skipping_ = false;
            offset_ = consumed;
        } else if (!skipping_) {
            line += static_cast<char>(c);
            if (line.size() > kMaxLine) {
                // Emit a truncated-marker record so the parser records the rejection.
                out.push_back({line, path_ + ':' + std::to_string(inode_) + ':' + std::to_string(offset_)});
                line.clear();
                skipping_ = true;
                offset_ = consumed;
            }
        } else {
            offset_ = consumed;
        }
    }
    const bool at_end = c == EOF;
    partial_ = at_end && !skipping_ ? line : std::string();
    status_.state = std::ferror(file_.get()) ? "error" : "ok";
    status_.detail = status_.state == "ok" ? "" : "read error";
    status_.records += out.size();
    // Renamed away: the old handle is drained, so move to the new file next poll.
    if (at_end && exists && path_inode != inode_) file_.reset();
    if (!exists) status_.detail = "file is missing; waiting for it to reappear";
    return out;
}

std::vector<RawRecord> FileCollector::take_remainder() {
    std::vector<RawRecord> out;
    if (!partial_.empty()) out.push_back({partial_, path_ + ':' + std::to_string(inode_) + ':' + std::to_string(offset_)});
    partial_.clear();
    return out;
}

}  // namespace sentinel
