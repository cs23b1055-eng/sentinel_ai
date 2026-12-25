#include <spdlog/spdlog.h>

#include <csignal>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <thread>

#include "sentinel/core/service.hpp"

using namespace sentinel;

namespace {
volatile std::sig_atomic_t g_stop = 0;
void on_signal(int) { g_stop = 1; }

const char* kUsage = R"(SentinelAI command line

Usage: sentinel-cli --db FILE COMMAND [args]

  init                      create the first administrator
  import FILE               ingest a log file
  import-iocs FILE          load indicators from CSV
  import-feed FILE NAME     load a one-value-per-line block list
  tree | clusters           decision tree of your triage; K-means groups
  simulate SCENARIO [N]     normal, bruteforce, compromise, portscan, process, mixed, baseline
  add-collector TYPE [PATH] file PATH | journal
  monitor                   poll collectors until interrupted
  alerts | stats | incidents
  explain ALERT_ID          built-in (non-AI) explanation
  train | detect            train and run the anomaly model
  evaluate                  anomaly pipeline check on labelled synthetic data
  report FILE.html          write a security report
  export events|alerts|incidents FILE.csv
  backup FILE               copy the database
  verify                    check database integrity and the audit chain

Credentials come from SENTINEL_USER and SENTINEL_PASSWORD, or are prompted for.
)";

std::string prompt(const char* env, const std::string& label) {
    if (const char* v = std::getenv(env)) return v;
    std::cerr << label << ": " << std::flush;
    std::string v;
    std::getline(std::cin, v);
    return v;
}

void write_file(const std::string& path, const std::string& content) {
    std::ofstream out(path, std::ios::binary);
    out << content;
    if (!out.flush()) throw std::runtime_error("cannot write " + path);
}

void print(const IngestResult& r) {
    std::cout << "stored " << r.stored << ", duplicates " << r.duplicates << ", rejected " << r.rejected
              << ", new or escalated alerts " << r.alerts << "\n";
}

int run(const std::vector<std::string>& args) {
    if (args.size() < 3 || args[0] != "--db") {
        std::cout << kUsage;
        return args.empty() || args[0] == "--help" ? 0 : 2;
    }
    const std::string command = args[2];
    const auto arg = [&](std::size_t i) -> std::string {
        if (args.size() <= 3 + i) throw std::invalid_argument("missing argument for " + command);
        return args[3 + i];
    };
    SentinelService service(args[1]);
    Store& store = service.store();

    if (command == "evaluate") {
        std::cout << to_json(evaluate_on_synthetic()).dump(2) << "\n";
        return 0;
    }
    if (command == "init") {
        if (service.auth().has_users()) {
            std::cerr << "already initialised\n";
            return 1;
        }
        const std::string user = prompt("SENTINEL_USER", "Administrator user name");
        const std::string password = prompt("SENTINEL_PASSWORD", "Password (10+ characters, input is visible)");
        service.auth().create_first_admin(user, password);
        std::cout << "administrator created\n";
        return 0;
    }
    const std::string user = prompt("SENTINEL_USER", "User");
    auto session = service.auth().login(user, prompt("SENTINEL_PASSWORD", "Password (input is visible)"));
    if (!session) {
        std::cerr << "sign-in failed\n";
        return 1;
    }
    Session& s = *session;
    service.auth().require(s, Permission::View);

    if (command == "import") {
        print(service.import_file(s, arg(0)));
    } else if (command == "import-iocs") {
        std::ifstream in(arg(0));
        if (!in) throw std::invalid_argument("cannot open " + arg(0));
        std::vector<std::string> errors;
        const std::string text((std::istreambuf_iterator<char>(in)), {});
        std::cout << service.import_indicators(s, text, errors) << " indicators loaded\n";
        for (const auto& e : errors) std::cout << "  skipped " << e << "\n";
    } else if (command == "import-feed") {
        std::ifstream in(arg(0));
        if (!in) throw std::invalid_argument("cannot open " + arg(0));
        std::vector<std::string> errors;
        const std::string text((std::istreambuf_iterator<char>(in)), {});
        std::cout << service.import_feed(s, text, arg(1), errors) << " indicators loaded, " << errors.size() << " lines skipped\n";
    } else if (command == "tree") {
        std::cout << service.explain_with_tree(s);
    } else if (command == "clusters") {
        std::cout << service.cluster_sources(s);
    } else if (command == "simulate") {
        const std::size_t n = args.size() > 4 ? std::stoul(args[4]) : 100;
        print(service.simulate(s, arg(0), n, 1));
    } else if (command == "add-collector") {
        service.add_collector(s, {arg(0), args.size() > 4 ? args[4] : ""});
        std::cout << "collector added\n";
    } else if (command == "monitor") {
        service.auth().require(s, Permission::Ingest);
        std::signal(SIGINT, on_signal);
        std::signal(SIGTERM, on_signal);
        while (!g_stop) {
            const auto r = service.poll_collectors();
            if (r.stored || r.rejected) print(r);
            std::this_thread::sleep_for(std::chrono::seconds(2));
        }
        for (const auto& c : service.collector_statuses())
            std::cout << c.name << ": " << c.state << " " << c.records << " records " << c.detail << "\n";
    } else if (command == "alerts") {
        for (const auto& a : store.alerts(100))
            std::cout << a.id << "  " << to_string(a.severity) << " (" << a.score << ")  " << a.rule_name << "  "
                      << a.source << "  events=" << a.event_count << "  " << a.status << (a.synthetic ? "  [synthetic]" : "") << "\n";
    } else if (command == "incidents") {
        for (const auto& i : service.incidents().list())
            std::cout << i.id << "  " << i.status << "  " << to_string(i.severity) << "  " << i.title << "\n";
    } else if (command == "stats") {
        const auto st = store.stats();
        std::cout << "events " << st.events << "\nopen alerts " << st.open_alerts << " (critical " << st.critical_alerts
                  << ", high " << st.high_alerts << ")\nactive incidents " << st.active_incidents
                  << "\nrejected records " << st.parse_failures << "\n";
    } else if (command == "explain") {
        const auto a = store.alert(arg(0));
        if (!a) throw std::invalid_argument("no such alert");
        std::cout << render_text(offline_analysis(*a, store.alert_events(a->id)));
    } else if (command == "train") {
        const auto m = service.train_model(s);
        std::cout << "model " << m.id << " trained on " << m.training_rows << " source-hours, threshold " << m.threshold << "\n";
    } else if (command == "detect") {
        std::cout << service.run_anomaly_detection(s) << " new anomaly alerts\n";
    } else if (command == "report") {
        write_file(arg(0), html_report(store, service.incidents()));
        std::cout << "report written\n";
    } else if (command == "export") {
        const std::string what = arg(0);
        if (what == "events") {
            EventFilter f;
            f.limit = 100000;
            write_file(arg(1), events_csv(store.events(f)));
        } else if (what == "alerts") {
            write_file(arg(1), alerts_csv(store.alerts(100000)));
        } else if (what == "incidents") {
            write_file(arg(1), incidents_csv(service.incidents().list(100000)));
        } else {
            throw std::invalid_argument("export events|alerts|incidents");
        }
        std::cout << "exported\n";
    } else if (command == "backup") {
        service.backup(s, arg(0));
        std::cout << "backup written\n";
    } else if (command == "verify") {
        const bool db = store.db().integrity_ok(), audit = store.verify_audit_chain();
        std::cout << "database integrity: " << (db ? "ok" : "FAILED") << "\naudit chain: " << (audit ? "ok" : "BROKEN") << "\n";
        return db && audit ? 0 : 1;
    } else {
        std::cerr << "unknown command\n" << kUsage;
        return 2;
    }
    return 0;
}
}  // namespace

int main(int argc, char** argv) {
    try {
        return run({argv + 1, argv + argc});
    } catch (const std::exception& e) {
        std::cerr << "error: " << e.what() << "\n";
        return 1;
    }
}
