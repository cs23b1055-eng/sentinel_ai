#include "sentinel/security/auth.hpp"

#include <openssl/crypto.h>
#include <openssl/evp.h>

#include <algorithm>

namespace sentinel {
namespace {

constexpr std::uint64_t kN = 1 << 15, kR = 8, kP = 1;
constexpr std::size_t kKeyLen = 32;

std::string derive(const std::string& password, const std::string& salt, std::uint64_t n, std::uint64_t r, std::uint64_t p) {
    unsigned char key[kKeyLen];
    if (EVP_PBE_scrypt(password.data(), password.size(), reinterpret_cast<const unsigned char*>(salt.data()), salt.size(),
                       n, r, p, 64 * 1024 * 1024, key, sizeof key) != 1)
        throw std::runtime_error("password hashing failed");
    static const char* digits = "0123456789abcdef";
    std::string out;
    for (unsigned char c : key) {
        out += digits[c >> 4];
        out += digits[c & 15];
    }
    return out;
}

const std::vector<Permission> kAll{Permission::View,        Permission::Ingest,      Permission::Triage,
                                   Permission::ManageIntel, Permission::ManageRules, Permission::ManageUsers,
                                   Permission::ManageSettings, Permission::ViewAudit};

}  // namespace

std::string to_string(Permission p) {
    switch (p) {
        case Permission::View: return "view";
        case Permission::Ingest: return "ingest";
        case Permission::Triage: return "triage";
        case Permission::ManageIntel: return "manage_intel";
        case Permission::ManageRules: return "manage_rules";
        case Permission::ManageUsers: return "manage_users";
        case Permission::ManageSettings: return "manage_settings";
        case Permission::ViewAudit: return "view_audit";
    }
    return "unknown";
}

bool role_has(const std::string& role, Permission p) {
    if (role == "admin") return true;
    if (role == "analyst")
        return p == Permission::View || p == Permission::Ingest || p == Permission::Triage || p == Permission::ManageIntel;
    return role == "viewer" && p == Permission::View;
}

std::string hash_password(const std::string& password) {
    const std::string salt = random_hex(16);
    return "scrypt$" + std::to_string(kN) + "$" + std::to_string(kR) + "$" + std::to_string(kP) + "$" + salt + "$" +
           derive(password, salt, kN, kR, kP);
}

bool verify_password(const std::string& password, const std::string& stored) {
    const auto parts = split(stored, '$');
    if (parts.size() != 6 || parts[0] != "scrypt") return false;
    try {
        const std::string got = derive(password, parts[4], std::stoull(parts[1]), std::stoull(parts[2]), std::stoull(parts[3]));
        return got.size() == parts[5].size() && CRYPTO_memcmp(got.data(), parts[5].data(), got.size()) == 0;
    } catch (const std::exception&) {
        return false;
    }
}

AuthService::AuthService(Store& store) : store_(store) {
    auto& db = store_.db();
    Transaction tx(db);
    for (auto p : kAll) db.prepare("INSERT OR IGNORE INTO permissions VALUES(?)").bind(to_string(p)).run();
    for (const std::string role : {"admin", "analyst", "viewer"}) {
        db.prepare("INSERT OR IGNORE INTO roles VALUES(?)").bind(role).run();
        for (auto p : kAll)
            if (role_has(role, p))
                db.prepare("INSERT OR IGNORE INTO role_permissions VALUES(?,?)").bind(role).bind(to_string(p)).run();
    }
    tx.commit();
}

bool AuthService::has_users() {
    std::lock_guard lock(store_.db().mutex());
    auto s = store_.db().prepare("SELECT 1 FROM users LIMIT 1");
    return s.step();
}

void AuthService::insert_user(const std::string& username, const std::string& password, const std::string& role) {
    if (username.empty() || username.size() > 64 || sanitize(username, 64) != username || trim(username) != username)
        throw AuthError("user name must be 1-64 printable characters without surrounding spaces");
    if (password.size() < kMinPassword || password.size() > 256)
        throw AuthError("password must be 10-256 characters");
    if (role != "admin" && role != "analyst" && role != "viewer") throw AuthError("unknown role");
    const std::string hash = hash_password(password);
    std::lock_guard lock(store_.db().mutex());
    {
        auto s = store_.db().prepare("SELECT 1 FROM users WHERE username=?");
        s.bind(username);
        if (s.step()) throw AuthError("that user name is taken");
    }
    store_.db().prepare("INSERT INTO users(username,password_hash,role,created) VALUES(?,?,?,?)")
        .bind(username).bind(hash).bind(role).bind(now_ms()).run();
}

void AuthService::create_first_admin(const std::string& username, const std::string& password) {
    Transaction tx(store_.db());
    if (has_users()) throw AuthError("an account already exists");
    insert_user(username, password, "admin");
    store_.audit(username, "user.bootstrap", username);
    tx.commit();
}

void AuthService::create_user(Session& actor, const std::string& username, const std::string& password, const std::string& role) {
    require(actor, Permission::ManageUsers);
    insert_user(username, password, role);
    store_.audit(actor.username, "user.create", username, "role=" + role);
}

void AuthService::set_active(Session& actor, std::int64_t user_id, bool active) {
    require(actor, Permission::ManageUsers);
    if (user_id == actor.user_id && !active) throw AuthError("you cannot disable your own account");
    std::lock_guard lock(store_.db().mutex());
    store_.db().prepare("UPDATE users SET active=?, failed_attempts=0, locked_until=0 WHERE id=?")
        .bind(active ? 1 : 0).bind(user_id).run();
    store_.audit(actor.username, active ? "user.enable" : "user.disable", std::to_string(user_id));
}

void AuthService::change_password(Session& actor, const std::string& current, const std::string& next) {
    require(actor, Permission::View);
    if (next.size() < kMinPassword || next.size() > 256) throw AuthError("password must be 10-256 characters");
    std::string stored;
    std::lock_guard lock(store_.db().mutex());
    {
        auto s = store_.db().prepare("SELECT password_hash FROM users WHERE id=?");
        s.bind(actor.user_id);
        if (s.step()) stored = s.text(0);
    }
    if (!verify_password(current, stored)) throw AuthError("current password is wrong");
    store_.db().prepare("UPDATE users SET password_hash=? WHERE id=?").bind(hash_password(next)).bind(actor.user_id).run();
    store_.audit(actor.username, "user.password_change", actor.username);
}

std::vector<User> AuthService::users(Session& actor) {
    require(actor, Permission::ManageUsers);
    std::lock_guard lock(store_.db().mutex());
    auto s = store_.db().prepare("SELECT id,username,role,active FROM users ORDER BY username");
    std::vector<User> out;
    while (s.step()) out.push_back({s.integer(0), s.text(1), s.text(2), s.integer(3) != 0});
    return out;
}

std::optional<Session> AuthService::login(const std::string& username, const std::string& password, TimeMs now) {
    std::lock_guard lock(store_.db().mutex());
    Session session;
    std::string hash;
    bool active = false;
    int failures = 0;
    TimeMs locked = 0;
    {
        auto s = store_.db().prepare("SELECT id,username,password_hash,role,active,failed_attempts,locked_until FROM users WHERE username=?");
        s.bind(username);
        if (s.step()) {
            session.user_id = s.integer(0);
            session.username = s.text(1);
            hash = s.text(2);
            session.role = s.text(3);
            active = s.integer(4) != 0;
            failures = static_cast<int>(s.integer(5));
            locked = s.integer(6);
        }
    }
    // Unknown users still pay for one derivation so timing does not reveal which names exist.
    static const std::string decoy = hash_password(random_hex(16));
    const bool correct = verify_password(password, hash.empty() ? decoy : hash);
    if (hash.empty() || !active || now < locked || !correct) {
        if (!hash.empty() && now >= locked && !correct) {
            const bool lock_now = failures + 1 >= kMaxFailures;
            store_.db().prepare("UPDATE users SET failed_attempts=?, locked_until=? WHERE id=?")
                .bind(lock_now ? 0 : failures + 1).bind(lock_now ? now + kLockMs : 0).bind(session.user_id).run();
        }
        store_.audit(sanitize(username, 64), "auth.login_failed", sanitize(username, 64));
        return std::nullopt;
    }
    store_.db().prepare("UPDATE users SET failed_attempts=0, locked_until=0 WHERE id=?").bind(session.user_id).run();
    store_.audit(session.username, "auth.login", session.username);
    session.last_active = now;
    return session;
}

void AuthService::logout(Session& s) {
    if (s.user_id) store_.audit(s.username, "auth.logout", s.username);
    s = Session{};
}

void AuthService::require(Session& s, Permission p, TimeMs now) {
    if (s.user_id == 0) throw AuthError("not signed in");
    if (now - s.last_active > kIdleMs) {
        s = Session{};
        throw AuthError("session expired; sign in again");
    }
    {
        std::lock_guard lock(store_.db().mutex());
        auto q = store_.db().prepare("SELECT role,active FROM users WHERE id=?");
        q.bind(s.user_id);
        if (!q.step() || q.integer(1) == 0) {
            s = Session{};
            throw AuthError("account is disabled");
        }
        s.role = q.text(0);
    }
    if (!role_has(s.role, p)) throw AuthError("your role does not allow: " + to_string(p));
    s.last_active = now;
}

}  // namespace sentinel
