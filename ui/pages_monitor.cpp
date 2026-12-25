// Dashboard, live monitoring, event explorer and detection rules.
#include <QCheckBox>
#include <QComboBox>
#include <QFileDialog>
#include <QFormLayout>
#include <QGridLayout>
#include <QHBoxLayout>
#include <QInputDialog>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QSpinBox>
#include <QSplitter>
#include <QVBoxLayout>

#include "charts.hpp"
#include "common.hpp"

namespace sentinel::ui {
namespace {

const QStringList kEventHeaders{"Time", "Severity", "Category", "Action", "User", "Source IP", "Host", "Message"};

std::vector<TableModel::Row> event_rows(const std::vector<Event>& events) {
    std::vector<TableModel::Row> rows;
    for (const auto& e : events)
        rows.push_back({qs(e.id),
                        {qs(format_time(e.timestamp)), qs(to_string(e.severity)), qs(e.category), qs(e.action), qs(e.user),
                         qs(e.src_ip), qs(e.host), (e.synthetic ? "[synthetic] " : "") + qs(e.message)},
                        static_cast<int>(e.severity)});
    return rows;
}

class Dashboard : public Page {
public:
    explicit Dashboard(Context& c) : Page(c) {
        auto* layout = new QVBoxLayout(this);
        auto* cards = new QGridLayout;
        const char* names[] = {"Total events", "Events / last minute", "Open alerts", "Critical alerts",
                               "High alerts", "Active incidents", "Resolved incidents", "Rejected records"};
        for (int i = 0; i < 8; ++i) {
            auto* card = new QLabel;
            card->setObjectName("card");
            card->setTextFormat(Qt::RichText);
            titles_ << names[i];
            cards_.push_back(card);
            cards->addWidget(card, i / 4, i % 4);
        }
        layout->addLayout(cards);
        auto* charts = new QGridLayout;
        timeline_ = new BarChart("Events per minute (last 30 minutes)", false);
        severity_ = new BarChart("Event severity", true);
        category_ = new BarChart("Event categories", true);
        threats_ = new BarChart("Alerts by detection", true);
        charts->addWidget(timeline_, 0, 0);
        charts->addWidget(severity_, 0, 1);
        charts->addWidget(category_, 1, 0);
        charts->addWidget(threats_, 1, 1);
        layout->addLayout(charts, 2);
        recent_ = new DataTable({"Time", "Severity", "Detection", "Source", "Status"}, "No alerts yet.");
        incidents_ = new DataTable({"Updated", "Severity", "Incident", "Status"}, "No incidents yet.");
        auto* lists = new QHBoxLayout;
        for (auto* t : {recent_, incidents_}) t->horizontalHeader()->setSectionResizeMode(QHeaderView::Stretch);
        lists->addWidget(recent_, 3);
        lists->addWidget(incidents_, 2);
        layout->addLayout(lists, 2);
        health_ = new QLabel;
        health_->setTextFormat(Qt::PlainText);
        health_->setWordWrap(true);
        layout->addWidget(health_);
    }

    void refresh() override {
        auto& store = ctx_.service.store();
        const Stats s = store.stats();
        const std::int64_t values[] = {s.events, s.events_last_minute, s.open_alerts, s.critical_alerts,
                                       s.high_alerts, s.active_incidents, s.resolved_incidents, s.parse_failures};
        for (int i = 0; i < 8; ++i)
            cards_[static_cast<std::size_t>(i)]->setText(
                QString("<div style='color:#8a9bb0'>%1</div><div style='font-size:24px;font-weight:bold'>%2</div>")
                    .arg(titles_[i]).arg(values[i]));
        std::vector<Bar> bars;
        for (std::size_t i = 0; i < s.timeline.size(); ++i)
            bars.push_back({i % 10 == 0 ? qs(format_time(s.timeline[i].first)).mid(11, 5) : QString(),
                            static_cast<double>(s.timeline[i].second), QColor("#27c4c4")});
        timeline_->set_bars(std::move(bars));
        bars.clear();
        for (int i = 4; i >= 0; --i) {
            const auto sev = static_cast<Severity>(i);
            const auto it = s.by_severity.find(to_string(sev));
            bars.push_back({qs(to_string(sev)), it == s.by_severity.end() ? 0.0 : static_cast<double>(it->second), severity_color(sev)});
        }
        severity_->set_bars(std::move(bars));
        const auto simple = [](const std::map<std::string, std::int64_t>& m, const char* color) {
            std::vector<Bar> out;
            for (const auto& [k, v] : m) out.push_back({qs(k), static_cast<double>(v), QColor(color)});
            return out;
        };
        category_->set_bars(simple(s.by_category, "#3d8bfd"));
        threats_->set_bars(simple(s.by_rule, "#27c4c4"));

        std::vector<TableModel::Row> rows;
        for (const auto& a : store.alerts(8))
            rows.push_back({qs(a.id), {qs(format_time(a.updated)), qs(to_string(a.severity)), qs(a.rule_name), qs(a.source), qs(a.status)},
                            static_cast<int>(a.severity)});
        recent_->set_rows(std::move(rows));
        rows.clear();
        for (const auto& i : ctx_.service.incidents().list(8))
            rows.push_back({qs(i.id), {qs(format_time(i.updated)), qs(to_string(i.severity)), qs(i.title), qs(i.status)},
                            static_cast<int>(i.severity)});
        incidents_->set_rows(std::move(rows));

        QStringList parts;
        for (const auto& c : ctx_.service.collector_statuses())
            parts << qs(c.name + ": " + c.state + " (" + std::to_string(c.records) + " records) " + c.detail);
        health_->setText("System health - database: ok | collectors: " +
                         (parts.isEmpty() ? QString("none configured (add them under Settings)") : parts.join("; ")));
    }

private:
    QStringList titles_;
    std::vector<QLabel*> cards_;
    BarChart *timeline_, *severity_, *category_, *threats_;
    DataTable *recent_, *incidents_;
    QLabel* health_;
};

/// Shared by live monitoring (auto-refresh, newest first) and the explorer (paged).
class Events : public Page {
public:
    Events(Context& c, bool live) : Page(c), live_(live) {
        auto* layout = new QVBoxLayout(this);
        auto* bar = new QHBoxLayout;
        search_ = new QLineEdit;
        search_->setPlaceholderText("Search message, user, address, host, command...");
        category_ = new QComboBox;
        category_->addItem("All categories", "");
        for (const char* v : {"authentication", "access", "network", "process", "file", "system", "application"})
            category_->addItem(v, v);
        severity_ = new QComboBox;
        for (int i = 0; i < 5; ++i) severity_->addItem(qs("Min: " + to_string(static_cast<Severity>(i))), i);
        bar->addWidget(search_, 1);
        bar->addWidget(category_);
        bar->addWidget(severity_);
        if (live_) {
            pause_ = new QCheckBox("Pause");
            bar->addWidget(pause_);
        }
        auto* import = new QPushButton("Import log file...");
        auto* simulate = new QPushButton("Generate test data...");
        bar->addWidget(import);
        bar->addWidget(simulate);
        layout->addLayout(bar);

        auto* split = new QSplitter(Qt::Vertical);
        table_ = new DataTable(kEventHeaders, "No events. Import a log file, configure a collector, or generate synthetic test data.");
        detail_ = new QPlainTextEdit;
        detail_->setReadOnly(true);
        detail_->setPlaceholderText("Select an event to inspect it.");
        split->addWidget(table_);
        split->addWidget(detail_);
        split->setStretchFactor(0, 4);
        layout->addWidget(split, 1);
        auto* pager = new QHBoxLayout;
        count_ = new QLabel;
        pager->addWidget(count_, 1);
        if (!live_) {
            auto* prev = new QPushButton("Previous");
            auto* next = new QPushButton("Next");
            pager->addWidget(prev);
            pager->addWidget(next);
            connect(prev, &QPushButton::clicked, this, [this] { offset_ = std::max(0, offset_ - kPage); refresh(); });
            connect(next, &QPushButton::clicked, this, [this] {
                if (offset_ + kPage < total_) offset_ += kPage;
                refresh();
            });
        }
        layout->addLayout(pager);

        const auto refilter = [this] { offset_ = 0; refresh(); };
        connect(search_, &QLineEdit::textChanged, this, refilter);
        connect(category_, &QComboBox::currentIndexChanged, this, refilter);
        connect(severity_, &QComboBox::currentIndexChanged, this, refilter);
        connect(table_->selectionModel(), &QItemSelectionModel::selectionChanged, this, [this] {
            const auto e = ctx_.service.store().event(table_->current_id().toStdString());
            if (!e) return;
            detail_->setPlainText(qs(to_json(*e).dump(2, ' ', false, nlohmann::json::error_handler_t::replace) +
                                     "\n\nRaw record:\n" + e->raw));
        });
        connect(import, &QPushButton::clicked, this, [this] {
            const QString path = QFileDialog::getOpenFileName(this, "Import log file");
            if (path.isEmpty()) return;
            run_in_background(
                this,
                [this, path = path.toStdString(), s = ctx_.session]() mutable {
                    const auto r = ctx_.service.import_file(s, path);
                    return qs("Stored " + std::to_string(r.stored) + ", duplicates " + std::to_string(r.duplicates) +
                              ", rejected " + std::to_string(r.rejected) + ", alerts " + std::to_string(r.alerts));
                },
                [this](const QString& m) { ctx_.notify(m); refresh(); });
        });
        connect(simulate, &QPushButton::clicked, this, [this] {
            bool ok = false;
            const QString scenario = QInputDialog::getItem(
                this, "Generate synthetic test data", "Events are clearly marked as synthetic.\nScenario:",
                {"mixed", "normal", "bruteforce", "compromise", "portscan", "process", "baseline"}, 0, false, &ok);
            if (!ok) return;
            run_in_background(
                this,
                [this, sc = scenario.toStdString(), s = ctx_.session]() mutable {
                    const auto r = ctx_.service.simulate(s, sc, 200, static_cast<unsigned>(now_ms()));
                    return qs("Generated " + std::to_string(r.stored) + " synthetic events, " + std::to_string(r.alerts) + " alerts");
                },
                [this](const QString& m) { ctx_.notify(m); refresh(); });
        });
    }

    void refresh() override {
        if (pause_ && pause_->isChecked()) return;
        EventFilter f;
        f.text = search_->text().toStdString();
        f.category = category_->currentData().toString().toStdString();
        f.min_severity = severity_->currentData().toInt();
        f.limit = kPage;
        f.offset = offset_;
        total_ = static_cast<int>(ctx_.service.store().count_events(f));
        table_->set_rows(event_rows(ctx_.service.store().events(f)));
        count_->setText(total_ == 0 ? QString("0 events")
                                    : QString("Showing %1-%2 of %3 matching events")
                                          .arg(offset_ + 1).arg(std::min(offset_ + kPage, total_)).arg(total_));
    }

private:
    static constexpr int kPage = 500;
    bool live_;
    int offset_ = 0, total_ = 0;
    QLineEdit* search_;
    QComboBox *category_, *severity_;
    QCheckBox* pause_ = nullptr;
    DataTable* table_;
    QPlainTextEdit* detail_;
    QLabel* count_;
};

class Rules : public Page {
public:
    explicit Rules(Context& c) : Page(c) {
        auto* layout = new QVBoxLayout(this);
        table_ = new DataTable({"Rule", "Enabled", "Name", "Threshold", "Window (s)", "Base score", "MITRE ATT&CK", "Description"},
                               "No rules.");
        layout->addWidget(table_, 1);
        auto* bar = new QHBoxLayout;
        auto* edit = new QPushButton("Edit selected rule...");
        auto* train = new QPushButton("Train anomaly model");
        auto* detect = new QPushButton("Run anomaly detection (last 24 h)");
        auto* toggle = new QPushButton("Enable / disable model");
        auto* tree = new QPushButton("Decision tree of my triage");
        auto* groups = new QPushButton("Cluster sources");
        for (auto* b : {edit, train, detect, toggle, tree, groups}) bar->addWidget(b);
        bar->addStretch();
        layout->addLayout(bar);
        model_ = new QLabel;
        model_->setTextFormat(Qt::PlainText);
        model_->setWordWrap(true);
        layout->addWidget(model_);
        analysis_ = new QPlainTextEdit;
        analysis_->setReadOnly(true);
        analysis_->setPlaceholderText("Decision tree and clustering results appear here.");
        layout->addWidget(analysis_, 1);
        connect(tree, &QPushButton::clicked, this, [this] {
            guard(this, [this] { analysis_->setPlainText(qs(ctx_.service.explain_with_tree(ctx_.session))); });
        });
        connect(groups, &QPushButton::clicked, this, [this] {
            guard(this, [this] { analysis_->setPlainText(qs(ctx_.service.cluster_sources(ctx_.session))); });
        });

        connect(edit, &QPushButton::clicked, this, [this] { edit_rule(); });
        connect(train, &QPushButton::clicked, this, [this] {
            run_in_background(
                this,
                [this, s = ctx_.session]() mutable {
                    const auto m = ctx_.service.train_model(s);
                    return qs("Model " + std::to_string(m.id) + " trained on " + std::to_string(m.training_rows) + " source-hours");
                },
                [this](const QString& m) { ctx_.notify(m); refresh(); });
        });
        connect(detect, &QPushButton::clicked, this, [this] {
            run_in_background(
                this,
                [this, s = ctx_.session]() mutable {
                    return qs(std::to_string(ctx_.service.run_anomaly_detection(s)) + " new anomaly alerts");
                },
                [this](const QString& m) { ctx_.notify(m); });
        });
        connect(toggle, &QPushButton::clicked, this, [this] {
            guard(this, [this] {
                const auto models = ctx_.service.store().models();
                if (models.empty()) throw std::runtime_error("no model has been trained");
                ctx_.service.set_model_active(ctx_.session, models.front().id, !models.front().active);
                refresh();
            });
        });
    }

    void refresh() override {
        std::vector<TableModel::Row> rows;
        for (const auto& r : ctx_.service.store().rules())
            rows.push_back({qs(r.id), {qs(r.id), r.enabled ? "yes" : "no", qs(r.name), r.threshold, r.window_seconds,
                                       r.base_score, qs(r.mitre.empty() ? "" : r.mitre + " " + mitre_name(r.mitre)), qs(r.description)}});
        table_->set_rows(std::move(rows));
        const auto models = ctx_.service.store().models();
        if (models.empty()) {
            model_->setText("Anomaly model: none. Training needs at least 20 source-hours of baseline events "
                            "(generate the 'baseline' scenario to try it with synthetic data).");
            return;
        }
        const auto& m = models.front();
        model_->setText(qs("Anomaly model version " + std::to_string(m.id) + " (Isolation Forest) - " +
                           (m.active ? "active" : "disabled") + ", trained " + format_time(m.created) + " on " +
                           std::to_string(m.training_rows) + " source-hours, threshold " + std::to_string(m.threshold).substr(0, 5) +
                           "\n" + m.metrics + "\nThe check uses synthetic data only and says nothing about accuracy on real traffic."));
    }

private:
    void edit_rule() {
        const std::string id = table_->current_id().toStdString();
        for (auto r : ctx_.service.store().rules()) {
            if (r.id != id) continue;
            QDialog dialog(this);
            dialog.setWindowTitle(qs(r.id + " " + r.name));
            auto* form = new QFormLayout(&dialog);
            auto* enabled = new QCheckBox;
            enabled->setChecked(r.enabled);
            const auto spin = [](int value, int lo, int hi) {
                auto* s = new QSpinBox;
                s->setRange(lo, hi);
                s->setValue(value);
                return s;
            };
            auto* threshold = spin(r.threshold, 1, 100000);
            auto* window = spin(r.window_seconds, 1, 86400);
            auto* score = spin(r.base_score, 0, 100);
            form->addRow("Enabled", enabled);
            form->addRow("Threshold", threshold);
            form->addRow("Window (seconds)", window);
            form->addRow("Base score", score);
            auto* save = new QPushButton("Save");
            form->addRow(save);
            connect(save, &QPushButton::clicked, &dialog, &QDialog::accept);
            if (dialog.exec() != QDialog::Accepted) return;
            r.enabled = enabled->isChecked();
            r.threshold = threshold->value();
            r.window_seconds = window->value();
            r.base_score = score->value();
            if (guard(this, [&] { ctx_.service.save_rule(ctx_.session, r); })) ctx_.notify("Rule saved");
            refresh();
            return;
        }
        ctx_.notify("Select a rule first");
    }

    DataTable* table_;
    QLabel* model_;
    QPlainTextEdit* analysis_;
};

}  // namespace

Page* make_dashboard_page(Context& c) { return new Dashboard(c); }
Page* make_live_page(Context& c) { return new Events(c, true); }
Page* make_events_page(Context& c) { return new Events(c, false); }
Page* make_rules_page(Context& c) { return new Rules(c); }

}  // namespace sentinel::ui
