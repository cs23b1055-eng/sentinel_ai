// AI assistant, reports, audit log and settings.
#include <QApplication>
#include <QCheckBox>
#include <QComboBox>
#include <QFile>
#include <QFileDialog>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QInputDialog>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QSaveFile>
#include <QSpinBox>
#include <QTabWidget>
#include <QTextEdit>
#include <QVBoxLayout>

#include "common.hpp"
#include "export.hpp"
#include "llm_client.hpp"
#include "secrets.hpp"

namespace sentinel::ui {
namespace {

class Assistant : public Page {
public:
    Assistant(Context& c, const std::function<void(std::function<void(const QString&)>)>& register_select)
        : Page(c), client_(new LlmClient(this)) {
        auto* layout = new QVBoxLayout(this);
        alerts_ = new QComboBox;
        question_ = new QLineEdit;
        question_->setPlaceholderText("Ask about this alert (leave empty for an explanation)");
        ask_ = new QPushButton("Analyse");
        auto* preview = new QPushButton("Preview evidence");
        auto* row = new QHBoxLayout;
        row->addWidget(question_, 1);
        row->addWidget(ask_);
        row->addWidget(preview);
        provider_ = new QLabel;
        provider_->setTextFormat(Qt::PlainText);
        output_ = new QPlainTextEdit;
        output_->setReadOnly(true);
        output_->setPlaceholderText("Choose an alert and press Analyse.");
        layout->addWidget(alerts_);
        layout->addLayout(row);
        layout->addWidget(provider_);
        layout->addWidget(output_, 1);
        register_select([this](const QString& id) {
            refresh();
            const int i = alerts_->findData(id);
            if (i >= 0) alerts_->setCurrentIndex(i);
            output_->clear();
        });
        connect(ask_, &QPushButton::clicked, this, [this] { analyse(); });
        connect(question_, &QLineEdit::returnPressed, this, [this] { analyse(); });
        connect(preview, &QPushButton::clicked, this, [this] {
            const auto a = current();
            if (!a) return;
            const auto ev = build_evidence(*a, ctx_.service.store().alert_events(a->id));
            output_->setPlainText("This is the evidence that would be sent to the model:\n\n" +
                                  qs(ev.document.dump(2, ' ', false, nlohmann::json::error_handler_t::replace)));
        });
    }

    void refresh() override {
        const QString selected = alerts_->currentData().toString();
        alerts_->clear();
        for (const auto& a : ctx_.service.store().alerts(200))
            alerts_->addItem(qs("[" + to_string(a.severity) + "] " + a.rule_name + " - " + a.source + "  (" + a.id + ")"), qs(a.id));
        const int i = alerts_->findData(selected);
        if (i >= 0) alerts_->setCurrentIndex(i);
        const AiConfig cfg = ctx_.service.settings().ai;
        provider_->setText("Provider: " + qs(cfg.provider) +
                           (cfg.provider == "offline" ? " (built-in rule-based explainer, not AI; configure a model in Settings)" : ""));
    }

private:
    std::optional<Alert> current() {
        auto a = ctx_.service.store().alert(alerts_->currentData().toString().toStdString());
        if (!a) ctx_.notify("Choose an alert first");
        return a;
    }

    void analyse() {
        const auto alert = current();
        if (!alert || !ask_->isEnabled()) return;
        const auto events = ctx_.service.store().alert_events(alert->id);
        const AiConfig cfg = ctx_.service.settings().ai;
        if (cfg.provider == "offline") {
            output_->setPlainText(qs(render_text(offline_analysis(*alert, events))));
            return;
        }
        const auto evidence = build_evidence(*alert, events);
        HttpRequest request;
        if (!guard(this, [&] {
                ctx_.service.auth().require(ctx_.session, Permission::Triage);
                request = build_request(cfg, system_prompt(), user_prompt(evidence, question_->text().toStdString()),
                                        cfg.provider == "offline" || cfg.provider == "ollama" ? std::string() : api_key().toStdString());
            }))
            return;
        ctx_.service.store().audit(ctx_.session.username, "ai.request", alert->id, cfg.provider + " " + request.url);
        ask_->setEnabled(false);
        output_->setPlainText("Waiting for the model...");
        client_->post(request, [this, cfg, evidence, alert = *alert, events](int status, const std::string& body, const QString& error) {
            ask_->setEnabled(true);
            try {
                if (!error.isEmpty()) throw std::runtime_error("cannot reach the provider: " + error.toStdString());
                Analysis a = parse_analysis(response_text(cfg, status, body), evidence);
                a.producer = cfg.provider + " " + cfg.model;
                output_->setPlainText(qs(render_text(a)));
            } catch (const std::exception& e) {
                output_->setPlainText("The AI analysis failed: " + QString::fromUtf8(e.what()) +
                                      "\n\nShowing the built-in explanation instead.\n\n" +
                                      qs(render_text(offline_analysis(alert, events))));
            }
        });
    }

    LlmClient* client_;
    QComboBox* alerts_;
    QLineEdit* question_;
    QPushButton* ask_;
    QLabel* provider_;
    QPlainTextEdit* output_;
};

void save_text(const QString& path, const std::string& text) {
    QSaveFile f(path);
    if (!f.open(QIODevice::WriteOnly) || f.write(text.data(), static_cast<qint64>(text.size())) < 0 || !f.commit())
        throw std::runtime_error("cannot write " + path.toStdString());
}

class Reports : public Page {
public:
    explicit Reports(Context& c) : Page(c) {
        auto* layout = new QVBoxLayout(this);
        auto* row = new QHBoxLayout;
        const auto add = [this, row](const QString& text, const QString& file, std::function<void(const QString&)> write) {
            auto* b = new QPushButton(text);
            row->addWidget(b);
            connect(b, &QPushButton::clicked, this, [this, file, write] {
                const QString path = QFileDialog::getSaveFileName(this, "Save", file);
                if (path.isEmpty()) return;
                if (guard(this, [&] {
                        ctx_.service.auth().require(ctx_.session, Permission::View);
                        write(path);
                        ctx_.service.store().audit(ctx_.session.username, "report.export", path.toStdString());
                    }))
                    ctx_.notify("Saved " + path);
            });
        };
        add("Export PDF...", "sentinel-report.pdf", [this](const QString& p) {
            write_pdf(qs(html_report(ctx_.service.store(), ctx_.service.incidents())), p);
        });
        add("Export HTML...", "sentinel-report.html",
            [this](const QString& p) { save_text(p, html_report(ctx_.service.store(), ctx_.service.incidents())); });
        add("Events CSV...", "events.csv", [this](const QString& p) {
            EventFilter f;
            f.limit = 100000;
            save_text(p, events_csv(ctx_.service.store().events(f)));
        });
        add("Alerts CSV...", "alerts.csv", [this](const QString& p) { save_text(p, alerts_csv(ctx_.service.store().alerts(100000))); });
        add("Incidents CSV...", "incidents.csv",
            [this](const QString& p) { save_text(p, incidents_csv(ctx_.service.incidents().list(100000))); });
        row->addStretch();
        layout->addLayout(row);
        preview_ = new QTextEdit;
        preview_->setReadOnly(true);
        layout->addWidget(preview_, 1);
    }
    void refresh() override { preview_->setHtml(qs(html_report(ctx_.service.store(), ctx_.service.incidents()))); }

private:
    QTextEdit* preview_;
};

class Audit : public Page {
public:
    explicit Audit(Context& c) : Page(c) {
        auto* layout = new QVBoxLayout(this);
        status_ = new QLabel;
        table_ = new DataTable({"Time", "Actor", "Action", "Target", "Detail"}, "Nothing to show (administrators only).");
        layout->addWidget(status_);
        layout->addWidget(table_, 1);
    }
    void refresh() override {
        if (!role_has(ctx_.session.role, Permission::ViewAudit)) {
            status_->setText("Your role cannot view the audit log.");
            table_->set_rows({});
            return;
        }
        std::vector<TableModel::Row> rows;
        for (const auto& e : ctx_.service.store().audit_entries(1000))
            rows.push_back({QString::number(e.id), {qs(format_time(e.ts)), qs(e.actor), qs(e.action), qs(e.target), qs(e.detail)}});
        table_->set_rows(std::move(rows));
        status_->setText(ctx_.service.store().verify_audit_chain() ? "Hash chain verified."
                                                                   : "WARNING: the audit log hash chain is broken.");
    }

private:
    QLabel* status_;
    DataTable* table_;
};

class SettingsPage : public Page {
public:
    explicit SettingsPage(Context& c) : Page(c) {
        auto* layout = new QVBoxLayout(this);
        auto* tabs = new QTabWidget;
        layout->addWidget(tabs);
        tabs->addTab(general_tab(), "General and AI");
        tabs->addTab(collector_tab(), "Log sources");
        tabs->addTab(account_tab(), "Users and data");
    }

    void refresh() override {
        std::vector<TableModel::Row> rows;
        for (const auto& c : ctx_.service.collector_configs())
            rows.push_back({qs(c.type + "\n" + c.target), {qs(c.type), qs(c.target)}});
        collectors_->set_rows(std::move(rows));
        rows.clear();
        if (role_has(ctx_.session.role, Permission::ManageUsers))
            guard(this, [&] {
                for (const auto& u : ctx_.service.auth().users(ctx_.session))
                    rows.push_back({QString::number(u.id), {qs(u.username), qs(u.role), u.active ? "active" : "disabled"}});
            });
        users_->set_rows(std::move(rows));
        rows.clear();
        for (const auto& d : ctx_.service.store().diagnostics(200))
            rows.push_back({QString::number(rows.size()), {qs(format_time(d.ts)), qs(d.collector), qs(d.error), qs(d.sample)}});
        diagnostics_->set_rows(std::move(rows));
    }

private:
    QWidget* general_tab() {
        auto* page = new QWidget;
        auto* form = new QFormLayout(page);
        const Settings v = ctx_.service.settings();
        const auto spin = [](int value, int lo, int hi) {
            auto* s = new QSpinBox;
            s->setRange(lo, hi);
            s->setValue(value);
            return s;
        };
        auto* start = spin(v.work_start_hour, 0, 23);
        auto* end = spin(v.work_end_hour, 0, 24);
        auto* retention = spin(v.retention_days, 1, 3650);
        auto* notifications = new QCheckBox;
        notifications->setChecked(v.notifications);
        auto* notify_min = new QComboBox;
        notify_min->addItems({"Informational", "Low", "Medium", "High", "Critical"});
        notify_min->setCurrentIndex(static_cast<int>(v.notify_min));
        auto* provider = new QComboBox;
        provider->addItems({"offline", "ollama", "openai", "anthropic"});
        provider->setCurrentText(qs(v.ai.provider));
        auto* endpoint = new QLineEdit(qs(v.ai.endpoint));
        endpoint->setPlaceholderText("provider default");
        auto* model = new QLineEdit(qs(v.ai.model));
        model->setPlaceholderText("provider default (required for Ollama)");
        auto* external = new QCheckBox("I consent to sending alert evidence to a remote AI service");
        external->setChecked(v.ai.allow_external);
        auto* save = new QPushButton("Save settings");
        form->addRow("Working day starts (hour)", start);
        form->addRow("Working day ends (hour)", end);
        form->addRow("Keep events (days)", retention);
        form->addRow("Notifications", notifications);
        form->addRow("Notify from severity", notify_min);
        form->addRow("AI provider", provider);
        form->addRow("AI endpoint", endpoint);
        form->addRow("AI model", model);
        form->addRow("", external);
        auto* key = new QLineEdit;
        key->setEchoMode(QLineEdit::Password);
        key->setPlaceholderText(keyring_available() ? "stored in the desktop keyring"
                                                    : "keyring tool not found: use SENTINEL_AI_API_KEY");
        key->setEnabled(keyring_available());
        auto* key_row = new QHBoxLayout;
        auto* store_key = new QPushButton("Save key");
        auto* remove_key = new QPushButton("Remove key");
        key_row->addWidget(key, 1);
        key_row->addWidget(store_key);
        key_row->addWidget(remove_key);
        form->addRow("API key", key_row);
        const auto save_key = [this, key](const QString& value, const QString& done) {
            guard(this, [&] {
                ctx_.service.auth().require(ctx_.session, Permission::ManageSettings);
                if (!store_api_key(value)) throw std::runtime_error("the keyring refused the request");
                ctx_.service.store().audit(ctx_.session.username, value.isEmpty() ? "secret.remove" : "secret.save", "ai-api-key");
                key->clear();
                ctx_.notify(done);
            });
        };
        connect(store_key, &QPushButton::clicked, this, [key, save_key] {
            if (!key->text().isEmpty()) save_key(key->text(), "API key saved to the keyring");
        });
        connect(remove_key, &QPushButton::clicked, this, [save_key] { save_key("", "API key removed"); });
        form->addRow(save);
        connect(save, &QPushButton::clicked, this, [=, this] {
            Settings n;
            n.work_start_hour = start->value();
            n.work_end_hour = end->value();
            n.retention_days = retention->value();
            n.notifications = notifications->isChecked();
            n.notify_min = static_cast<Severity>(notify_min->currentIndex());
            n.ai = {provider->currentText().toStdString(), endpoint->text().trimmed().toStdString(),
                    model->text().trimmed().toStdString(), external->isChecked()};
            if (guard(this, [&] { ctx_.service.save_settings(ctx_.session, n); })) ctx_.notify("Settings saved");
        });
        return page;
    }

    QWidget* collector_tab() {
        auto* page = new QWidget;
        auto* layout = new QVBoxLayout(page);
        collectors_ = new DataTable({"Type", "Target"}, "No collectors. Add a log file such as /var/log/auth.log.");
        diagnostics_ = new DataTable({"Time", "Source", "Problem", "Sample"}, "No rejected records.");
        auto* row = new QHBoxLayout;
        auto* file = new QPushButton("Add log file...");
        auto* journal = new QPushButton("Add systemd journal");
        auto* windows = new QPushButton("Add Windows Security log");
        auto* remove = new QPushButton("Remove selected");
        for (auto* b : {file, journal, windows, remove}) row->addWidget(b);
        row->addStretch();
#ifdef _WIN32
        journal->setVisible(false);
#else
        windows->setVisible(false);
#endif
        layout->addLayout(row);
        layout->addWidget(collectors_, 1);
        layout->addWidget(new QLabel("Records that could not be parsed"));
        layout->addWidget(diagnostics_, 2);
        const auto add = [this](const CollectorConfig& cfg) {
            guard(this, [&] { ctx_.service.add_collector(ctx_.session, cfg); });
            refresh();
        };
        connect(file, &QPushButton::clicked, this, [this, add] {
            const QString path = QFileDialog::getOpenFileName(this, "Log file to follow");
            if (!path.isEmpty()) add({"file", path.toStdString()});
        });
        connect(journal, &QPushButton::clicked, this, [add] { add({"journal", ""}); });
        connect(windows, &QPushButton::clicked, this, [add] { add({"windows", "Security"}); });
        connect(remove, &QPushButton::clicked, this, [this] {
            guard(this, [this] {
                for (const auto& id : collectors_->selected_ids())
                    ctx_.service.remove_collector(ctx_.session, id.section('\n', 0, 0).toStdString(), id.section('\n', 1).toStdString());
            });
            refresh();
        });
        return page;
    }

    QWidget* account_tab() {
        auto* page = new QWidget;
        auto* layout = new QVBoxLayout(page);
        users_ = new DataTable({"User", "Role", "State"}, "Only administrators can manage users.");
        auto* row = new QHBoxLayout;
        const auto add = [row](const QString& t) {
            auto* b = new QPushButton(t);
            row->addWidget(b);
            return b;
        };
        auto* create = add("Add user...");
        auto* toggle = add("Enable / disable");
        auto* password = add("Change my password...");
        auto* theme = add("Toggle light / dark");
        auto* backup = add("Back up database...");
        auto* retention = add("Delete expired events");
        row->addStretch();
        layout->addLayout(row);
        layout->addWidget(users_, 1);

        const auto ask = [this](const QString& label, QLineEdit::EchoMode mode, bool& ok) {
            return QInputDialog::getText(this, "SentinelAI", label, mode, "", &ok).toStdString();
        };
        connect(create, &QPushButton::clicked, this, [this, ask] {
            bool ok = false;
            const auto name = ask("User name:", QLineEdit::Normal, ok);
            if (!ok) return;
            const auto pass = ask("Initial password (10+ characters):", QLineEdit::Password, ok);
            if (!ok) return;
            const QString role = QInputDialog::getItem(this, "Role", "Role:", {"analyst", "viewer", "admin"}, 0, false, &ok);
            if (!ok) return;
            guard(this, [&] { ctx_.service.auth().create_user(ctx_.session, name, pass, role.toStdString()); });
            refresh();
        });
        connect(toggle, &QPushButton::clicked, this, [this] {
            guard(this, [this] {
                const auto id = users_->current_id().toLongLong();
                for (const auto& u : ctx_.service.auth().users(ctx_.session))
                    if (u.id == id) ctx_.service.auth().set_active(ctx_.session, id, !u.active);
            });
            refresh();
        });
        connect(password, &QPushButton::clicked, this, [this, ask] {
            bool ok = false;
            const auto current = ask("Current password:", QLineEdit::Password, ok);
            if (!ok) return;
            const auto next = ask("New password (10+ characters):", QLineEdit::Password, ok);
            if (!ok) return;
            if (guard(this, [&] { ctx_.service.auth().change_password(ctx_.session, current, next); })) ctx_.notify("Password changed");
        });
        connect(theme, &QPushButton::clicked, this, [this] {
            const bool light = ctx_.service.store().setting("theme") != "light";
            ctx_.service.store().set_setting("theme", light ? "light" : "dark");
            QFile qss(light ? ":/light.qss" : ":/dark.qss");
            if (qss.open(QIODevice::ReadOnly)) qApp->setStyleSheet(QString::fromUtf8(qss.readAll()));
        });
        connect(backup, &QPushButton::clicked, this, [this] {
            const QString path = QFileDialog::getSaveFileName(this, "Back up database (new file)", "sentinel-backup.db");
            if (!path.isEmpty() && guard(this, [&] { ctx_.service.backup(ctx_.session, path.toStdString()); }))
                ctx_.notify("Backup written");
        });
        connect(retention, &QPushButton::clicked, this, [this] {
            if (QMessageBox::question(this, "Delete expired events",
                                      "Permanently delete events older than the retention period that no alert or "
                                      "incident refers to?") != QMessageBox::Yes)
                return;
            guard(this, [this] { ctx_.notify(QString("Deleted %1 events").arg(ctx_.service.apply_retention(ctx_.session))); });
        });
        return page;
    }

    DataTable *collectors_ = nullptr, *diagnostics_ = nullptr, *users_ = nullptr;
};

}  // namespace

Page* make_assistant_page(Context& c, std::function<void(std::function<void(const QString&)>)> register_select) {
    return new Assistant(c, register_select);
}
Page* make_reports_page(Context& c) { return new Reports(c); }
Page* make_audit_page(Context& c) { return new Audit(c); }
Page* make_settings_page(Context& c) { return new SettingsPage(c); }

}  // namespace sentinel::ui
