#include "../test_support.hpp"

using namespace sentinel;
using namespace testing_support;

TEST(Parser, SshFailureInIsoSyslog) {
    const auto r = parse_line("2025-03-04T10:11:12.500+05:30 web01 sshd[12]: Failed password for invalid user oracle from 198.51.100.7 port 5050 ssh2", "auth", "a:1");
    ASSERT_TRUE(r.event) << r.error;
    EXPECT_EQ(r.event->action, "login_failure");
    EXPECT_EQ(r.event->user, "oracle");
    EXPECT_EQ(r.event->src_ip, "198.51.100.7");
    EXPECT_EQ(r.event->host, "web01");
    EXPECT_EQ(r.event->category, "authentication");
    EXPECT_EQ(r.event->timestamp, *parse_iso8601("2025-03-04T04:41:12.500Z"));
}

TEST(Parser, Rfc3164AndSudoCommand) {
    const auto r = parse_line("Jan  5 09:08:07 db01 sudo:    bob : TTY=pts/0 ; PWD=/home/bob ; USER=root ; COMMAND=/bin/ls /root", "auth", "a:2");
    ASSERT_TRUE(r.event) << r.error;
    EXPECT_EQ(r.event->action, "process_start");
    EXPECT_EQ(r.event->user, "bob");
    EXPECT_EQ(r.event->command, "/bin/ls /root");
}

TEST(Parser, UserNameCannotSpoofTheSourceAddress) {
    const auto r = parse_line("2025-03-04T10:00:00Z h sshd[1]: Failed password for invalid user x from 10.0.0.1 port 1 from 198.51.100.7 port 22 ssh2", "a", "o");
    ASSERT_TRUE(r.event) << r.error;
    EXPECT_EQ(r.event->src_ip, "198.51.100.7");
}

TEST(Parser, JsonJournaldAndWindows) {
    auto r = parse_line(R"({"timestamp":"2025-03-04T10:00:00Z","action":"connection","src_ip":"10.0.0.2","dst_port":443})", "app", "o1");
    ASSERT_TRUE(r.event) << r.error;
    EXPECT_EQ(r.event->category, "network");
    r = parse_line(R"({"__REALTIME_TIMESTAMP":"1741082400000000","_HOSTNAME":"h","SYSLOG_IDENTIFIER":"sshd","MESSAGE":"Accepted publickey for amy from 10.1.1.1 port 4 ssh2: ED25519 SHA256:x"})", "journal", "o2");
    ASSERT_TRUE(r.event) << r.error;
    EXPECT_EQ(r.event->action, "login_success");
    r = parse_line(R"({"EventID":"4625","TimeCreated":"2025-03-04T10:00:00.1234567Z","Computer":"DC1","TargetUserName":"amy","IpAddress":"10.9.9.9"})", "win", "o3");
    ASSERT_TRUE(r.event) << r.error;
    EXPECT_EQ(r.event->action, "login_failure");
    EXPECT_EQ(r.event->host, "dc1");
}

TEST(Parser, RejectsMalformedInputWithAReason) {
    for (const char* line : {"complete garbage", "{not json", R"({"action":"x"})", R"({"timestamp":1,"user":5})",
                             R"({"timestamp":"2025-03-04T10:00:00Z","src_ip":"999.1.1.1"})",
                             R"({"timestamp":"2999-01-01T00:00:00Z"})", "Foo 1 10:00:00 h p: m"}) {
        const auto r = parse_line(line, "s", "o");
        EXPECT_FALSE(r.event) << line;
        EXPECT_FALSE(r.error.empty()) << line;
    }
    EXPECT_TRUE(parse_line("   ", "s", "o").blank);
    EXPECT_FALSE(parse_line(std::string(20000, 'a'), "s", "o").event);
}

TEST(Util, SanitizeRemovesControlCharactersAndBadUtf8) {
    EXPECT_EQ(sanitize("a\x1b[31m\nb", 100), "a [31m b");
    EXPECT_EQ(sanitize("ok\xff\xc0\xaf", 100), "ok???");
    EXPECT_EQ(sanitize("h\xc3\xa9llo", 100), "h\xc3\xa9llo");
    EXPECT_EQ(sanitize("abcdef", 3), "abc");
}

TEST(FileCollector, FollowsAppendsRotationTruncationAndResumes) {
    TempDir dir;
    const auto path = dir.file("app.log");
    write(path, "one\ntwo\npart");
    FileCollector c(path);
    auto r = c.poll(100);
    ASSERT_EQ(r.size(), 2u);
    write(path, "ial\n", true);
    r = c.poll(100);
    ASSERT_EQ(r.size(), 1u);
    EXPECT_EQ(r[0].line, "partial");

    const std::string checkpoint = c.checkpoint();
    write(path, "after-restart\n", true);
    FileCollector resumed(path, checkpoint);
    r = resumed.poll(100);
    ASSERT_EQ(r.size(), 1u);
    EXPECT_EQ(r[0].line, "after-restart");

    write(path, "last-before-rotate\n", true);
    std::filesystem::rename(path, dir.file("app.log.1"));
    write(path, "new-file\n");
    r = resumed.poll(100);  // drains the renamed file
    ASSERT_EQ(r.size(), 1u);
    EXPECT_EQ(r[0].line, "last-before-rotate");
    r = resumed.poll(100);
    ASSERT_EQ(r.size(), 1u);
    EXPECT_EQ(r[0].line, "new-file");

    write(path, "x\n");  // truncated in place
    r = resumed.poll(100);
    ASSERT_EQ(r.size(), 1u);
    EXPECT_EQ(r[0].line, "x");
}

TEST(FileCollector, ReportsInaccessibleSources) {
    TempDir dir;
    FileCollector missing(dir.file("nope.log"));
    EXPECT_TRUE(missing.poll(10).empty());
    EXPECT_EQ(missing.status().state, "error");
    FileCollector directory(dir.path.string());
    EXPECT_TRUE(directory.poll(10).empty());
    EXPECT_EQ(directory.status().state, "error");
}

TEST(Synthetic, IsFlaggedAndReproducible) {
    const auto a = generate_scenario(Scenario::Mixed, 100, 3, 1700000000000);
    const auto b = generate_scenario(Scenario::Mixed, 100, 3, 1700000000000);
    ASSERT_EQ(a.size(), b.size());
    for (std::size_t i = 0; i < a.size(); ++i) {
        EXPECT_TRUE(a[i].synthetic);
        EXPECT_EQ(a[i].action, b[i].action);
    }
    EXPECT_THROW(scenario_from_string("nope"), std::invalid_argument);
}

TEST(FileImport, KeepsAFinalLineWithoutANewline) {
    TempDir dir;
    write(dir.file("a.log"), "2025-03-04T10:00:00Z h sshd[1]: Failed password for a from 10.0.0.9 port 1 ssh2\n"
                             "2025-03-04T10:00:01Z h sshd[1]: Failed password for a from 10.0.0.9 port 2 ssh2");
    SentinelService s(":memory:");
    auto me = admin(s);
    EXPECT_EQ(s.import_file(me, dir.file("a.log")).stored, 2u);
}

TEST(Indicators, BlockListFeedsDoNotOverrideAnalystDecisions) {
    std::vector<std::string> errors;
    const auto list = parse_feed("# comment\n192.0.2.1\n2001:db8::1 ; note\nbad.example.test\n1.2.3\n" + std::string(64, 'a') + "\n", "f", errors);
    ASSERT_EQ(list.size(), 4u);
    EXPECT_EQ(list[1].type, "ipv6");
    EXPECT_EQ(list[3].type, "sha256");
    EXPECT_EQ(errors.size(), 1u);
    SentinelService s(":memory:");
    auto me = admin(s);
    s.add_indicator(me, {"ipv4", "192.0.2.1", "benign", "analyst", 90});
    EXPECT_EQ(s.import_feed(me, "192.0.2.1\n192.0.2.2\n", "feed", errors), 1);
    for (const auto& i : s.store().indicators())
        if (i.value == "192.0.2.1") { EXPECT_EQ(i.reputation, "benign"); }
}

TEST(Parser, PkexecCommand) {
    const auto r = parse_line("2025-03-04T10:00:00Z h pkexec[9]: amy: Executing command [USER=root] [TTY=unknown] [CWD=/home/amy] [COMMAND=/usr/bin/cat /etc/shadow]", "a", "o");
    ASSERT_TRUE(r.event) << r.error;
    EXPECT_EQ(r.event->action, "process_start");
    EXPECT_EQ(r.event->user, "amy");
    EXPECT_EQ(r.event->command, "/usr/bin/cat /etc/shadow");
}
