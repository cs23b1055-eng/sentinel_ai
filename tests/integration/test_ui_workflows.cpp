// Drives the real widgets: buttons are clicked and the dialogs they open are filled in.
#include <QApplication>
#include <QComboBox>
#include <QDialogButtonBox>
#include <QElapsedTimer>
#include <QFileDialog>
#include <QInputDialog>
#include <QLineEdit>
#include <QListWidget>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QSpinBox>
#include <QTabWidget>
#include <QTimer>
#include <deque>

#include "../test_support.hpp"
#include "export.hpp"
#include "main_window.hpp"
#include "secrets.hpp"

using namespace sentinel;
using namespace testing_support;

namespace {

enum Page { Dashboard, Live, Events, Rules, Alerts, Incidents, Intel, Assistant, Reports, Audit, Settings_ };

/// Answers modal dialogs in the order they appear.
class Responder : public QObject {
public:
    using Handler = std::function<void(QWidget*)>;
    Responder() {
        connect(&timer_, &QTimer::timeout, this, [this] {
            QWidget* w = QApplication::activeModalWidget();
            if (!w || w == last_) return;
            last_ = w;
            if (auto* box = qobject_cast<QMessageBox*>(w); box && box->icon() == QMessageBox::Warning) {
                warnings << box->text();
                box->accept();
            } else if (!queue_.empty()) {
                auto h = std::move(queue_.front());
                queue_.pop_front();
                h(w);
            } else {
                warnings << "unexpected dialog: " + w->windowTitle();
                static_cast<QDialog*>(w)->reject();
            }
            last_ = nullptr;
        });
        timer_.start(15);
    }
    Responder& then(Handler h) {
        queue_.push_back(std::move(h));
        return *this;
    }
    Responder& text(const QString& value) {
        return then([value](QWidget* w) {
            auto* d = qobject_cast<QInputDialog*>(w);
            ASSERT_NE(d, nullptr);
            d->setTextValue(value);
            d->accept();
        });
    }
    Responder& file(const std::string& path) {
        return then([path](QWidget* w) {
            auto* d = qobject_cast<QFileDialog*>(w);
            ASSERT_NE(d, nullptr);
            d->selectFile(QString::fromStdString(path));
            static_cast<QDialog*>(d)->accept();
        });
    }
    bool done() const { return queue_.empty(); }
    QStringList warnings;

private:
    QTimer timer_;
    std::deque<Handler> queue_;
    QWidget* last_ = nullptr;
};

bool wait_until(const std::function<bool()>& condition, int ms = 20000) {
    QElapsedTimer t;
    t.start();
    while (!condition() && t.elapsed() < ms) QApplication::processEvents(QEventLoop::AllEvents, 20);
    ui::wait_for_background();
    QApplication::processEvents();
    return condition();
}

QPushButton* button(QWidget& root, const QString& label) {
    for (auto* b : root.findChildren<QPushButton*>())
        if (b->isVisible() && b->text() == label) return b;
    ADD_FAILURE() << "no visible button " << label.toStdString();
    static QPushButton none;
    return &none;
}

ui::DataTable* table(QWidget& root, const QString& first_header) {
    for (auto* t : root.findChildren<ui::DataTable*>())
        if (t->isVisible() && t->model()->headerData(0, Qt::Horizontal).toString() == first_header) return t;
    return nullptr;
}

bool shows(QWidget& root, const QString& needle) {
    for (auto* e : root.findChildren<QPlainTextEdit*>())
        if (e->isVisible() && e->toPlainText().contains(needle)) return true;
    return false;
}

}  // namespace

TEST(UiWorkflow, FirstRunCreatesTheAdministratorAndSignsIn) {
    SentinelService s(":memory:");
    Responder r;
    r.then([](QWidget* w) {
        const auto edits = w->findChildren<QLineEdit*>();
        ASSERT_EQ(edits.size(), 3);
        edits[0]->setText("admin");
        edits[1]->setText("correct-horse-battery");
        edits[2]->setText("correct-horse-battery");
        w->findChild<QDialogButtonBox*>()->button(QDialogButtonBox::Ok)->click();
    });
    const auto session = ui::sign_in(s);
    ASSERT_TRUE(session);
    EXPECT_EQ(session->role, "admin");
}

TEST(UiWorkflow, AnalystDoesAWholeInvestigationThroughTheInterface) {
    TempDir dir;
    SentinelService s(dir.file("ui.db"));
    auto me = admin(s);
    ui::apply_theme(s);
    ui::MainWindow window(s, me);
    window.show();
    Responder r;
    const auto count = [&s] { return s.store().stats().events; };
    const std::string root = SENTINEL_SOURCE_DIR;

    window.show_page(Intel);
    r.file(root + "/data/sample_iocs/sample_iocs.csv");
    button(window, "Import CSV...")->click();
    EXPECT_GE(s.store().indicators().size(), 5u);
    r.then([](QWidget* w) {
        w->findChild<QLineEdit*>()->setText("192.0.2.200");
        w->findChild<QDialogButtonBox*>()->button(QDialogButtonBox::Ok)->click();
    });
    const auto before = s.store().indicators().size();
    button(window, "Add indicator...")->click();
    EXPECT_EQ(s.store().indicators().size(), before + 1);
    table(window, "Type")->selectRow(0);
    button(window, "Remove selected")->click();
    EXPECT_EQ(s.store().indicators().size(), before);

    window.show_page(Live);
    r.file(root + "/data/sample_logs/auth_sample.log");
    button(window, "Import log file...")->click();
    EXPECT_TRUE(wait_until([&] { return count() >= 16; }));
    r.text("baseline");
    button(window, "Generate test data...")->click();
    EXPECT_TRUE(wait_until([&] { return count() >= 2000; }));

    window.show_page(Rules);
    button(window, "Train anomaly model")->click();
    EXPECT_TRUE(wait_until([&] { return s.store().active_model().has_value(); }));
    window.show_page(Live);
    r.text("portscan");
    const auto so_far = count();
    button(window, "Generate test data...")->click();
    EXPECT_TRUE(wait_until([&] { return count() >= so_far + 200; }));
    window.show_page(Rules);
    button(window, "Run anomaly detection (last 24 h)")->click();
    EXPECT_TRUE(wait_until([&] {
        for (const auto& a : s.store().alerts(1000))
            if (a.rule_id == "ML001") return true;
        return false;
    }));
    button(window, "Enable / disable model")->click();
    EXPECT_FALSE(s.store().active_model().has_value());
    button(window, "Cluster sources")->click();
    EXPECT_TRUE(shows(window, "Group 1"));
    table(window, "Rule")->selectRow(0);
    r.then([](QWidget* w) {
        w->findChildren<QSpinBox*>().at(0)->setValue(7);
        for (auto* b : w->findChildren<QPushButton*>())
            if (b->text() == "Save") b->click();
    });
    button(window, "Edit selected rule...")->click();
    EXPECT_EQ(s.store().rules().front().threshold, 7);

    window.show_page(Alerts);
    auto* alerts = table(window, "Last seen");
    ASSERT_GE(alerts->model()->rowCount(), 4);
    alerts->selectRow(0);
    button(window, "Mark false positive")->click();
    EXPECT_EQ(s.store().alerts(1000, "false_positive").size(), 1u);
    button(window, "Reopen")->click();
    EXPECT_TRUE(s.store().alerts(1000, "false_positive").empty());
    // Escalate two alerts from different sources so the tree has positives to learn from.
    QItemSelection selection;
    QSet<QString> sources;
    for (int row = 0; row < alerts->model()->rowCount() && sources.size() < 3; ++row) {
        const QString source = alerts->model()->index(row, 4).data().toString();
        if (sources.contains(source)) continue;
        sources.insert(source);
        selection.select(alerts->model()->index(row, 0), alerts->model()->index(row, 7));
    }
    alerts->selectionModel()->select(selection, QItemSelectionModel::ClearAndSelect);
    r.text("Investigate suspicious logins");
    button(window, "Create incident from selection...")->click();
    ASSERT_EQ(s.incidents().list().size(), 1u);
    const std::string id = s.incidents().list().front().id;
    EXPECT_GE(s.incidents().alerts(id).size(), 2u);

    window.show_page(Rules);
    button(window, "Decision tree of my triage")->click();
    EXPECT_TRUE(shows(window, "Decision tree over"));

    window.show_page(Incidents);
    table(window, "Updated")->selectRow(0);
    r.text("admin");
    button(window, "Assign...")->click();
    r.text("Investigating");
    button(window, "Change status...")->click();
    r.text("Checked with the account owner.");
    button(window, "Add note...")->click();
    r.text("Critical");
    button(window, "Change severity...")->click();
    r.text("Resolved").text("Password reset and source reviewed.");
    button(window, "Change status...")->click();
    EXPECT_EQ(s.incidents().get(id)->status, "Resolved");
    EXPECT_EQ(s.incidents().get(id)->severity, Severity::Critical);
    EXPECT_EQ(s.incidents().get(id)->assignee, "admin");
    EXPECT_EQ(s.incidents().notes(id).size(), 1u);

    window.show_page(Alerts);
    table(window, "Last seen")->selectRow(0);
    button(window, "Investigate in AI Assistant")->click();
    button(window, "Analyse")->click();
    EXPECT_TRUE(shows(window, "rule-based, not AI"));
    button(window, "Preview evidence")->click();
    EXPECT_TRUE(shows(window, "would be sent to the model"));

    window.show_page(Reports);
    const auto save = [&](const char* label, const std::string& name) {
        r.file(dir.file(name));
        button(window, label)->click();
        std::error_code ec;
        EXPECT_GT(std::filesystem::file_size(dir.file(name), ec), 0u) << name;
    };
    save("Export PDF...", "r.pdf");
    save("Export HTML...", "r.html");
    save("Events CSV...", "e.csv");
    save("Alerts CSV...", "a.csv");
    save("Incidents CSV...", "i.csv");
    std::string magic(5, ' ');
    std::ifstream(dir.file("r.pdf")).read(magic.data(), 5);
    EXPECT_EQ(magic, "%PDF-");

    window.show_page(Audit);
    EXPECT_GT(table(window, "Time")->model()->rowCount(), 10);

    window.show_page(Settings_);
    button(window, "Save settings")->click();
    auto* tabs = window.findChild<QTabWidget*>(QString(), Qt::FindChildrenRecursively);
    for (auto* t : window.findChildren<QTabWidget*>())
        if (t->isVisible()) tabs = t;
    tabs->setCurrentIndex(1);
    write(dir.file("watched.log"), "");
    r.file(dir.file("watched.log"));
    button(window, "Add log file...")->click();
    EXPECT_EQ(s.collector_configs().size(), 1u);
    table(window, "Type")->selectRow(0);
    button(window, "Remove selected")->click();
    EXPECT_TRUE(s.collector_configs().empty());

    tabs->setCurrentIndex(2);
    r.text("analyst1").text("analyst-password").text("analyst");
    button(window, "Add user...")->click();
    EXPECT_TRUE(s.auth().login("analyst1", "analyst-password"));
    for (int row = 0; row < table(window, "User")->model()->rowCount(); ++row)
        if (table(window, "User")->model()->index(row, 0).data().toString() == "analyst1") table(window, "User")->selectRow(row);
    button(window, "Enable / disable")->click();
    EXPECT_FALSE(s.auth().login("analyst1", "analyst-password"));
    r.text("correct-horse-battery").text("a-brand-new-password");
    button(window, "Change my password...")->click();
    EXPECT_TRUE(s.auth().login("admin", "a-brand-new-password"));
    button(window, "Toggle light / dark")->click();
    button(window, "Toggle light / dark")->click();
    r.file(dir.file("backup.db"));
    button(window, "Back up database...")->click();
    EXPECT_TRUE(std::filesystem::exists(dir.file("backup.db")));
    r.then([](QWidget* w) { qobject_cast<QMessageBox*>(w)->button(QMessageBox::Yes)->click(); });
    button(window, "Delete expired events")->click();

    r.then([](QWidget* w) { static_cast<QDialog*>(w)->accept(); });
    for (auto* b : window.findChildren<QPushButton*>())
        if (b->text().startsWith("Notifications (")) b->click();
    EXPECT_EQ(s.store().stats().unread_notifications, 0);

    EXPECT_TRUE(r.done()) << "a dialog that was expected did not open";
    EXPECT_TRUE(r.warnings.isEmpty()) << r.warnings.join(" | ").toStdString();
    button(window, "Sign out")->click();
    EXPECT_TRUE(window.signed_out());
}

#ifndef _WIN32
TEST(UiWorkflow, ApiKeyGoesThroughTheKeyringToolOnStandardInput) {
    TempDir dir;
    // Stand-in for secret-tool: records its arguments and keeps the secret in a file.
    write(dir.file("secret-tool"),
          "#!/bin/sh\ncd \"$(dirname \"$0\")\"\necho \"$@\" >> args\ncase $1 in store) cat > value;; lookup) cat value;; clear) rm -f value;; esac\n");
    std::filesystem::permissions(dir.file("secret-tool"), std::filesystem::perms::owner_all);
    qputenv("SENTINEL_SECRET_TOOL", QByteArray::fromStdString(dir.file("secret-tool")));
    qunsetenv("SENTINEL_AI_API_KEY");
    EXPECT_TRUE(ui::store_api_key("sk-test-12345"));
    EXPECT_EQ(ui::api_key(), "sk-test-12345");
    std::ifstream in(dir.file("args"));
    const std::string args((std::istreambuf_iterator<char>(in)), {});
    EXPECT_EQ(args.find("sk-test"), std::string::npos) << "the key must not be on a command line";
    EXPECT_TRUE(ui::store_api_key(""));
    EXPECT_EQ(ui::api_key(), "");
    qunsetenv("SENTINEL_SECRET_TOOL");
}
#endif
