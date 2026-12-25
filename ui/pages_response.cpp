// Alerts, incidents and threat intelligence.
#include <QComboBox>
#include <QDialog>
#include <QDialogButtonBox>
#include <QFile>
#include <QFileDialog>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QInputDialog>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QSpinBox>
#include <QSplitter>
#include <QTabWidget>
#include <QUrl>
#include <QVBoxLayout>

#include "common.hpp"
#include "llm_client.hpp"

namespace sentinel::ui {
namespace {

QPushButton* button(QHBoxLayout* bar, const QString& text) {
    auto* b = new QPushButton(text);
    bar->addWidget(b);
    return b;
}

class Alerts : public Page {
public:
    Alerts(Context& c, std::function<void(const QString&)> open_assistant) : Page(c) {
        auto* layout = new QVBoxLayout(this);
        auto* bar = new QHBoxLayout;
        status_ = new QComboBox;
        status_->addItem("All statuses", "");
        for (const char* s : {"open", "escalated", "dismissed", "false_positive"}) status_->addItem(s, s);
        bar->addWidget(status_);
        auto* incident = button(bar, "Create incident from selection...");
        auto* add = button(bar, "Add to incident...");
        auto* fp = button(bar, "Mark false positive");
        auto* dismiss = button(bar, "Dismiss");
        auto* reopen = button(bar, "Reopen");
        auto* ai = button(bar, "Investigate in AI Assistant");
        bar->addStretch();
        layout->addLayout(bar);
        auto* split = new QSplitter(Qt::Vertical);
        table_ = new DataTable({"Last seen", "Severity", "Score", "Detection", "Source", "Events", "Status", "Data"},
                               "No alerts. Alerts appear when a detection rule or the anomaly model fires.");
        detail_ = new QPlainTextEdit;
        detail_->setReadOnly(true);
        detail_->setPlaceholderText("Select an alert to see its explanation and evidence.");
        split->addWidget(table_);
        split->addWidget(detail_);
        layout->addWidget(split, 1);

        connect(status_, &QComboBox::currentIndexChanged, this, [this] { refresh(); });
        connect(table_->selectionModel(), &QItemSelectionModel::selectionChanged, this, [this] { show_detail(); });
        const auto set_status = [this](const char* status) {
            guard(this, [this, status] {
                for (const auto& id : table_->selected_ids())
                    ctx_.service.set_alert_status(ctx_.session, id.toStdString(), status);
                refresh();
            });
        };
        connect(fp, &QPushButton::clicked, this, [set_status] { set_status("false_positive"); });
        connect(dismiss, &QPushButton::clicked, this, [set_status] { set_status("dismissed"); });
        connect(reopen, &QPushButton::clicked, this, [set_status] { set_status("open"); });
        connect(incident, &QPushButton::clicked, this, [this] {
            std::vector<std::string> ids;
            for (const auto& id : table_->selected_ids()) ids.push_back(id.toStdString());
            if (ids.empty()) return ctx_.notify("Select one or more alerts first");
            const auto first = ctx_.service.store().alert(ids.front());
            bool ok = false;
            const QString title = QInputDialog::getText(this, "New incident", "Title:", QLineEdit::Normal,
                                                        first ? qs(first->rule_name + " - " + first->source) : "", &ok);
            if (!ok) return;
            guard(this, [&] {
                const auto i = ctx_.service.incidents().create(ctx_.session, title.toStdString(), ids);
                ctx_.notify("Created incident " + qs(i.id));
                refresh();
            });
        });
        connect(add, &QPushButton::clicked, this, [this] {
            const auto ids = table_->selected_ids();
            QStringList choices;
            for (const auto& i : ctx_.service.incidents().list())
                if (i.status != "Closed") choices << qs(i.id + "  " + i.title);
            if (ids.isEmpty() || choices.isEmpty()) return ctx_.notify("Select an alert; an open incident is also required");
            bool ok = false;
            const QString choice = QInputDialog::getItem(this, "Add to incident", "Incident:", choices, 0, false, &ok);
            if (!ok) return;
            guard(this, [&] {
                for (const auto& id : ids)
                    ctx_.service.incidents().add_alert(ctx_.session, choice.section(' ', 0, 0).toStdString(), id.toStdString());
                refresh();
            });
        });
        connect(ai, &QPushButton::clicked, this, [this, open_assistant] {
            if (table_->current_id().isEmpty()) return ctx_.notify("Select an alert first");
            open_assistant(table_->current_id());
        });
    }

    void refresh() override {
        std::vector<TableModel::Row> rows;
        for (const auto& a : ctx_.service.store().alerts(1000, status_->currentData().toString().toStdString()))
            rows.push_back({qs(a.id),
                            {qs(format_time(a.updated)), qs(to_string(a.severity)), a.score, qs(a.rule_name), qs(a.source),
                             a.event_count, qs(a.status), a.synthetic ? "synthetic" : "live"},
                            static_cast<int>(a.severity)});
        table_->set_rows(std::move(rows));
    }

private:
    void show_detail() {
        const auto a = ctx_.service.store().alert(table_->current_id().toStdString());
        if (!a) return;
        std::string text = a->rule_name + "  [" + a->id + "]\n" + to_string(a->severity) + ", score " +
                           std::to_string(a->score) + "\n\n" + a->explanation + "\n\nEvidence\n";
        for (const auto& e : a->evidence) text += "  - " + e + "\n";
        if (!a->mitre.empty()) text += "\nMITRE ATT&CK: " + a->mitre + " " + mitre_name(a->mitre) + "\n";
        text += "\nSuggested investigation steps\n";
        for (const auto& s : a->steps) text += "  - " + s + "\n";
        text += "\nLinked events\n";
        for (const auto& e : ctx_.service.store().alert_events(a->id))
            text += "  " + e.id + "  " + format_time(e.timestamp) + "  " + e.action + "  user=" + e.user + "  src=" + e.src_ip +
                    "  host=" + e.host + "\n";
        detail_->setPlainText(qs(text));
    }

    QComboBox* status_;
    DataTable* table_;
    QPlainTextEdit* detail_;
};

class Incidents : public Page {
public:
    explicit Incidents(Context& c) : Page(c) {
        auto* layout = new QVBoxLayout(this);
        auto* bar = new QHBoxLayout;
        auto* create = button(bar, "New incident...");
        auto* status = button(bar, "Change status...");
        auto* severity = button(bar, "Change severity...");
        auto* assign = button(bar, "Assign...");
        auto* note = button(bar, "Add note...");
        bar->addStretch();
        layout->addLayout(bar);
        auto* split = new QSplitter(Qt::Vertical);
        table_ = new DataTable({"Updated", "Severity", "Title", "Status", "Assignee", "Id"},
                               "No incidents. Create one from the Alerts page.");
        auto* tabs = new QTabWidget;
        timeline_ = new DataTable({"Time", "Kind", "Detail"}, "Select an incident to see its timeline.");
        summary_ = new QPlainTextEdit;
        summary_->setReadOnly(true);
        tabs->addTab(timeline_, "Timeline");
        tabs->addTab(summary_, "Alerts, evidence, notes");
        split->addWidget(table_);
        split->addWidget(tabs);
        layout->addWidget(split, 1);
        connect(table_->selectionModel(), &QItemSelectionModel::selectionChanged, this, [this] { show_detail(); });

        connect(create, &QPushButton::clicked, this, [this] {
            bool ok = false;
            const QString title = QInputDialog::getText(this, "New incident", "Title:", QLineEdit::Normal, "", &ok);
            if (ok) change([&] { ctx_.service.incidents().create(ctx_.session, title.toStdString(), {}); }, false);
        });
        connect(status, &QPushButton::clicked, this, [this] {
            const auto i = selected();
            if (!i) return;
            QStringList next;
            for (const auto& s : incident_statuses())
                if (can_transition(i->status, s)) next << qs(s);
            if (next.isEmpty()) return ctx_.notify("A closed incident cannot change");
            bool ok = false;
            const QString to = QInputDialog::getItem(this, "Status", "Move to:", next, 0, false, &ok);
            if (!ok) return;
            QString resolution;
            if (to == "Resolved") {
                resolution = QInputDialog::getMultiLineText(this, "Resolution", "What was found and done:", "", &ok);
                if (!ok) return;
            }
            change([&] { ctx_.service.incidents().set_status(ctx_.session, i->id, to.toStdString(), resolution.toStdString()); });
        });
        connect(severity, &QPushButton::clicked, this, [this] {
            const auto i = selected();
            if (!i) return;
            bool ok = false;
            const QString v = QInputDialog::getItem(this, "Severity", "Severity:",
                                                    {"Informational", "Low", "Medium", "High", "Critical"},
                                                    static_cast<int>(i->severity), false, &ok);
            if (ok) change([&] { ctx_.service.incidents().set_severity(ctx_.session, i->id, severity_from_string(v.toStdString())); });
        });
        connect(assign, &QPushButton::clicked, this, [this] {
            const auto i = selected();
            if (!i) return;
            bool ok = false;
            const QString who = QInputDialog::getText(this, "Assign", "User name (empty to unassign):", QLineEdit::Normal,
                                                      qs(ctx_.session.username), &ok);
            if (ok) change([&] { ctx_.service.incidents().assign(ctx_.session, i->id, who.trimmed().toStdString()); });
        });
        connect(note, &QPushButton::clicked, this, [this] {
            const auto i = selected();
            if (!i) return;
            bool ok = false;
            const QString body = QInputDialog::getMultiLineText(this, "Note", "Investigation note:", "", &ok);
            if (ok) change([&] { ctx_.service.incidents().add_note(ctx_.session, i->id, body.toStdString()); });
        });
    }

    void refresh() override {
        std::vector<TableModel::Row> rows;
        for (const auto& i : ctx_.service.incidents().list())
            rows.push_back({qs(i.id),
                            {qs(format_time(i.updated)), qs(to_string(i.severity)), qs(i.title), qs(i.status), qs(i.assignee), qs(i.id)},
                            static_cast<int>(i.severity)});
        table_->set_rows(std::move(rows));
    }

private:
    std::optional<Incident> selected() {
        auto i = ctx_.service.incidents().get(table_->current_id().toStdString());
        if (!i) ctx_.notify("Select an incident first");
        return i;
    }
    void change(const std::function<void()>& action, bool show = true) {
        if (guard(this, action)) ctx_.notify("Incident updated");
        refresh();
        if (show) show_detail();
    }
    void show_detail() {
        const std::string id = table_->current_id().toStdString();
        const auto i = ctx_.service.incidents().get(id);
        if (!i) return;
        std::vector<TableModel::Row> rows;
        int n = 0;
        for (const auto& t : ctx_.service.incidents().timeline(id))
            rows.push_back({QString::number(n++), {qs(format_time(t.ts)), qs(t.kind), qs(t.text)}});
        timeline_->set_rows(std::move(rows));
        std::string text = i->title + "\nStatus: " + i->status + "   Severity: " + to_string(i->severity) +
                           "   Assignee: " + (i->assignee.empty() ? "-" : i->assignee) + "\n";
        if (!i->resolution.empty()) text += "Resolution: " + i->resolution + "\n";
        text += "\nAlerts\n";
        for (const auto& a : ctx_.service.incidents().alerts(id)) {
            text += "  " + a.id + "  " + a.rule_name + " (" + a.source + ")\n";
            for (const auto& s : a.steps) text += "      next step: " + s + "\n";
        }
        text += "\nEvidence (" + std::to_string(ctx_.service.incidents().evidence(id).size()) + " events)\n\nNotes\n";
        for (const auto& note : ctx_.service.incidents().notes(id))
            text += "  " + format_time(note.created) + " " + note.author + ": " + note.body + "\n";
        summary_->setPlainText(qs(text));
    }

    DataTable *table_, *timeline_;
    QPlainTextEdit* summary_;
};

class Intel : public Page {
public:
    explicit Intel(Context& c) : Page(c) {
        auto* layout = new QVBoxLayout(this);
        auto* bar = new QHBoxLayout;
        auto* add = button(bar, "Add indicator...");
        auto* import = button(bar, "Import CSV...");
        auto* remove = button(bar, "Remove selected");
        auto* feed = button(bar, "Download feed...");
        client_ = new LlmClient(this);
        connect(feed, &QPushButton::clicked, this, [this] {
            bool ok = false;
            const QString url = QInputDialog::getText(this, "Download indicator feed",
                                                      "Feed address (https). Only a download; no data is uploaded.",
                                                      QLineEdit::Normal, "https://", &ok).trimmed();
            if (!ok) return;
            if (!guard(this, [&] {
                    ctx_.service.auth().require(ctx_.session, Permission::ManageIntel);
                    if (!url.startsWith("https://") && !is_local_url(url.toStdString()))
                        throw std::runtime_error("feeds must use https");
                }))
                return;
            client_->get(url.toStdString(), [this, url](int status, const std::string& body, const QString& error) {
                guard(this, [&] {
                    if (status != 200) throw std::runtime_error("download failed: " +
                        (error.isEmpty() ? "HTTP " + std::to_string(status) : error.toStdString()));
                    std::vector<std::string> errors;
                    const int n = ctx_.service.import_feed(ctx_.session, body, QUrl(url).host().toStdString(), errors);
                    ctx_.notify(QString("Feed: %1 indicators loaded, %2 lines skipped").arg(n).arg(errors.size()));
                    refresh();
                });
            });
        });
        bar->addStretch();
        layout->addLayout(bar);
        table_ = new DataTable({"Type", "Value", "Reputation", "Confidence", "Source", "Expires", "Last seen", "Description"},
                               "No indicators. Add one, or import data/sample_iocs/sample_iocs.csv.");
        layout->addWidget(table_, 1);
        layout->addWidget(new QLabel("Indicators are stored locally. SentinelAI never uploads logs to intelligence providers."));

        connect(add, &QPushButton::clicked, this, [this] {
            QDialog dialog(this);
            dialog.setWindowTitle("Add indicator");
            auto* form = new QFormLayout(&dialog);
            auto* type = new QComboBox;
            type->addItems({"ipv4", "ipv6", "domain", "md5", "sha1", "sha256"});
            auto* value = new QLineEdit;
            auto* reputation = new QComboBox;
            reputation->addItems({"malicious", "suspicious", "benign"});
            auto* confidence = new QSpinBox;
            confidence->setRange(0, 100);
            confidence->setValue(50);
            auto* source = new QLineEdit("analyst");
            auto* days = new QSpinBox;
            days->setRange(0, 3650);
            days->setSpecialValueText("never");
            form->addRow("Type", type);
            form->addRow("Value", value);
            form->addRow("Reputation", reputation);
            form->addRow("Confidence", confidence);
            form->addRow("Source", source);
            form->addRow("Expires in (days)", days);
            auto* buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
            form->addRow(buttons);
            connect(buttons, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
            connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
            if (dialog.exec() != QDialog::Accepted) return;
            Indicator i;
            i.type = type->currentText().toStdString();
            i.value = value->text().toStdString();
            i.reputation = reputation->currentText().toStdString();
            i.confidence = confidence->value();
            i.source = source->text().toStdString();
            if (days->value()) i.expires = now_ms() + days->value() * 86400000LL;
            guard(this, [&] { ctx_.service.add_indicator(ctx_.session, i); });
            refresh();
        });
        connect(import, &QPushButton::clicked, this, [this] {
            const QString path = QFileDialog::getOpenFileName(this, "Import indicators", {}, "CSV (*.csv);;All files (*)");
            if (path.isEmpty()) return;
            guard(this, [&] {
                QFile file(path);
                if (!file.open(QIODevice::ReadOnly) || file.size() > 10 * 1024 * 1024)
                    throw std::runtime_error("cannot read the file, or it is larger than 10 MiB");
                std::vector<std::string> errors;
                const int n = ctx_.service.import_indicators(ctx_.session, file.readAll().toStdString(), errors);
                ctx_.notify(QString("Imported %1 indicators, skipped %2 rows").arg(n).arg(errors.size()));
                if (!errors.empty()) QMessageBox::information(this, "Skipped rows", qs(errors.front()));
            });
            refresh();
        });
        connect(remove, &QPushButton::clicked, this, [this] {
            guard(this, [this] {
                for (const auto& id : table_->selected_ids()) ctx_.service.remove_indicator(ctx_.session, id.toStdString());
            });
            refresh();
        });
    }

    void refresh() override {
        std::vector<TableModel::Row> rows;
        for (const auto& i : ctx_.service.store().indicators())
            rows.push_back({qs(i.value), {qs(i.type), qs(i.value), qs(i.reputation), i.confidence, qs(i.source),
                                          i.expires ? qs(format_time(i.expires)) : "never", qs(format_time(i.last_seen)), qs(i.description)}});
        table_->set_rows(std::move(rows));
    }

private:
    DataTable* table_;
    LlmClient* client_;
};

}  // namespace

Page* make_alerts_page(Context& c, std::function<void(const QString&)> open) { return new Alerts(c, std::move(open)); }
Page* make_incidents_page(Context& c) { return new Incidents(c); }
Page* make_intel_page(Context& c) { return new Intel(c); }

}  // namespace sentinel::ui
