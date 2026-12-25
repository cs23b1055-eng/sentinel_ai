#pragma once
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

#include "sentinel/database/store.hpp"

namespace sentinel {

enum class Permission { View, Ingest, Triage, ManageIntel, ManageRules, ManageUsers, ManageSettings, ViewAudit };

std::string to_string(Permission p);
/// admin: everything; analyst: view, ingest, triage, intel; viewer: view only.
bool role_has(const std::string& role, Permission p);

/// Format: scrypt$N$r$p$salt$hash
std::string hash_password(const std::string& password);
bool verify_password(const std::string& password, const std::string& stored);

struct Session {
    std::int64_t user_id = 0;
    std::string username, role;
    TimeMs last_active = 0;
};

struct User {
    std::int64_t id = 0;
    std::string username, role;
    bool active = true;
};

struct AuthError : std::runtime_error {
    using std::runtime_error::runtime_error;
};

class AuthService {
public:
    static constexpr int kMaxFailures = 5;
    static constexpr TimeMs kLockMs = 15 * 60 * 1000;
    static constexpr TimeMs kIdleMs = 30 * 60 * 1000;
    static constexpr std::size_t kMinPassword = 10;

    explicit AuthService(Store& store);
    bool has_users();
    /// Only allowed while there are no users.
    void create_first_admin(const std::string& username, const std::string& password);
    void create_user(Session& actor, const std::string& username, const std::string& password, const std::string& role);
    void set_active(Session& actor, std::int64_t user_id, bool active);
    void change_password(Session& actor, const std::string& current, const std::string& next);
    std::vector<User> users(Session& actor);
    std::optional<Session> login(const std::string& username, const std::string& password, TimeMs now = now_ms());
    void logout(Session& s);
    /// Re-reads role and active flag, enforces idle expiry, then checks the permission. Throws AuthError.
    void require(Session& s, Permission p, TimeMs now = now_ms());

private:
    void insert_user(const std::string& username, const std::string& password, const std::string& role);
    Store& store_;
};

}  // namespace sentinel
