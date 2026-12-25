# Security

## Threats considered
Log content and indicator files are attacker-controlled; an analyst account may be guessed; the
AI provider sees whatever is sent to it.

| Control | Implementation |
|---|---|
| Untrusted input | size limits, control characters and bad UTF-8 removed, address validation |
| SQL injection | bound parameters only |
| Export injection | CSV formula prefix neutralised; HTML escaped; tooltips escaped |
| Passwords | scrypt (N=2^15, r=8, p=1), random salt, 10+ characters |
| Sessions | 30-minute idle expiry; role re-read on every check |
| Brute force | 15-minute lock after 5 failures |
| Authorisation | enforced in the service layer |
| Audit | SHA-256 hash chain |
| Secrets | AI key from `SENTINEL_AI_API_KEY` or the desktop keyring (passed on stdin) |
| At rest | optional SQLCipher build (`encrypted` preset), key from `SENTINEL_DB_KEY` |
| Feeds | HTTPS download only; cannot override indicators from another source |
| AI egress | remote hosts need consent and HTTPS; redirects not followed |
| Prompt injection | evidence is escaped JSON marked untrusted; claims must cite real event ids |
| Response actions | none: SentinelAI never blocks, deletes or changes the system |
| Least privilege | runs as a normal user; reads only files that user can read |

## Not covered
No encryption in the default build, no MFA, no protection against someone who can write the database file
(they can reset accounts and rebuild the audit chain). The command line accepts the password from
`SENTINEL_PASSWORD`, which other processes of the same user can read; prefer the prompt on shared
machines (it is not hidden while typing). Prompt-injection defences reduce risk but cannot
guarantee model behaviour: verify AI output. No independent security review or fuzzing was done.

## Dependencies
Qt 6, SQLite, OpenSSL 3, nlohmann/json, spdlog, fmt, GoogleTest (tests only), all from Ubuntu
packages. Keep them updated through the distribution.
