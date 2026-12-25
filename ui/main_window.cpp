#include "main_window.hpp"

#include <QApplication>
#include <QDialog>
#include <QDialogButtonBox>
#include <QFile>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QLineEdit>
#include <QStatusBar>
#include <QStyle>
#include <QTimer>
#include <QVBoxLayout>

static void load_resources() { Q_INIT_RESOURCE(resources); }

namespace sentinel::ui {

void apply_theme(SentinelService& service) {
    load_resources();
    QFile qss(service.store().setting("theme") == "light" ? ":/light.qss" : ":/dark.qss");
    if (qss.open(QIODevice::ReadOnly)) qApp->setStyleSheet(QString::fromUtf8(qss.readAll()));
}

std::optional<Session> sign_in(SentinelService& service) {
    const bool first_run = !service.auth().has_users();
    QDialog dialog;
    dialog.setWindowTitle(first_run ? "SentinelAI - create administrator" : "SentinelAI - sign in");
    dialog.setMinimumWidth(420);
    auto* form = new QFormLayout(&dialog);
    if (first_run) form->addRow(new QLabel("First run: create the administrator account (password 10+ characters)."));
    auto* user = new QLineEdit;
    auto* password = new QLineEdit;
    password->setEchoMode(QLineEdit::Password);
    auto* confirm = new QLineEdit;
    confirm->setEchoMode(QLineEdit::Password);
    form->addRow("User name", user);
    form->addRow("Password", password);
    if (first_run) form->addRow("Confirm password", confirm);
    auto* error = new QLabel;
    error->setStyleSheet("color:#ff5d6c");
    error->setTextFormat(Qt::PlainText);
    error->setWordWrap(true);
    form->addRow(error);
    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
    form->addRow(buttons);
    std::optional<Session> session;
    QObject::connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    QObject::connect(buttons, &QDialogButtonBox::accepted, &dialog, [&] {
        try {
            const std::string name = user->text().toStdString(), pass = password->text().toStdString();
            if (first_run && !service.auth().has_users()) {
                if (pass != confirm->text().toStdString()) throw AuthError("the passwords do not match");
                service.auth().create_first_admin(name, pass);
            }
            session = service.auth().login(name, pass);
            if (session) return dialog.accept();
            error->setText("Sign-in failed. After 5 wrong passwords an account is locked for 15 minutes.");
        } catch (const std::exception& e) {
            error->setText(QString::fromUtf8(e.what()));
        }
    });
    dialog.exec();
    return session;
}

MainWindow::MainWindow(SentinelService& service, Session session)
    : service_(service), session_(std::move(session)),
      context_{service_, session_, this, [this](const QString& m) { statusBar()->showMessage(m, 8000); }} {
    setWindowTitle("SentinelAI");
    resize(1360, 860);
    auto* central = new QWidget;
    auto* row = new QHBoxLayout(central);
    auto* side = new QVBoxLayout;
    auto* brand = new QLabel("SentinelAI");
    brand->setObjectName("brand");
    nav_ = new QListWidget;
    nav_->setObjectName("nav");
    nav_->setFixedWidth(210);
    stack_ = new QStackedWidget;
    bell_ = new QPushButton("Notifications");
    auto* user = new QLabel(qs(session_.username + " (" + session_.role + ")"));
    user->setTextFormat(Qt::PlainText);
    auto* out = new QPushButton("Sign out");
    side->addWidget(brand);
    side->addWidget(nav_, 1);
    side->addWidget(bell_);
    side->addWidget(user);
    side->addWidget(out);
    row->addLayout(side);
    row->addWidget(stack_, 1);
    setCentralWidget(central);

    std::function<void(const QString&)> select_alert;
    auto select = std::make_shared<std::function<void(const QString&)>>();
    constexpr int kAssistant = 7;
    const auto add = [this](const QString& name, Page* page) {
        nav_->addItem(name);
        stack_->addWidget(page);
        pages_.push_back(page);
    };
    add("Dashboard", make_dashboard_page(context_));
    add("Live Monitoring", make_live_page(context_));
    add("Security Events", make_events_page(context_));
    add("Threat Detection", make_rules_page(context_));
    add("Alerts", make_alerts_page(context_, [this, select](const QString& id) {
            nav_->setCurrentRow(kAssistant);
            if (*select) (*select)(id);
        }));
    add("Incidents", make_incidents_page(context_));
    add("Threat Intelligence", make_intel_page(context_));
    add("AI Assistant", make_assistant_page(context_, [select](auto f) { *select = std::move(f); }));
    add("Reports", make_reports_page(context_));
    add("Audit Logs", make_audit_page(context_));
    add("Settings", make_settings_page(context_));

    connect(nav_, &QListWidget::currentRowChanged, this, [this](int i) {
        stack_->setCurrentIndex(i);
        refresh_current();
    });
    nav_->setCurrentRow(0);
    connect(bell_, &QPushButton::clicked, this, [this] { show_notifications(); });
    connect(out, &QPushButton::clicked, this, [this] {
        service_.auth().logout(session_);
        signed_out_ = true;
        close();
    });
    if (QSystemTrayIcon::isSystemTrayAvailable()) {
        tray_ = new QSystemTrayIcon(style()->standardIcon(QStyle::SP_MessageBoxWarning), this);
        tray_->show();
    }
    const auto existing = service_.store().notifications(1);
    if (!existing.empty()) last_notification_ = existing.front().id;
    auto* timer = new QTimer(this);
    connect(timer, &QTimer::timeout, this, [this] { tick(); });
    timer->start(2000);
    qApp->installEventFilter(this);
    tick();
}

void MainWindow::expire_if_idle(TimeMs now) {
    if (signed_out_ || (session_.user_id != 0 && now - session_.last_active <= AuthService::kIdleMs)) return;
    service_.auth().logout(session_);
    signed_out_ = true;
    for (auto* dialog : findChildren<QDialog*>()) dialog->reject();
    close();
}

bool MainWindow::eventFilter(QObject* watched, QEvent* event) {
    if ((event->type() == QEvent::KeyPress || event->type() == QEvent::MouseButtonPress) && !signed_out_) {
        expire_if_idle(now_ms());
        if (signed_out_) return true;
        session_.last_active = now_ms();
    }
    return QMainWindow::eventFilter(watched, event);
}

void MainWindow::show_page(int index) { nav_->setCurrentRow(index); }

void MainWindow::refresh_current() {
    const int i = stack_->currentIndex();
    if (i >= 0 && i < static_cast<int>(pages_.size())) guard(this, [this, i] { pages_[static_cast<std::size_t>(i)]->refresh(); });
}

void MainWindow::tick() {
    try {
        expire_if_idle(now_ms());
        if (signed_out_) return;
        const Stats s = service_.store().stats();
        bell_->setText(QString("Notifications (%1)").arg(s.unread_notifications));
        const auto latest = service_.store().notifications(1);
        if (!latest.empty() && latest.front().id > last_notification_) {
            last_notification_ = latest.front().id;
            const QString title = qs(latest.front().title);
            statusBar()->showMessage(qs(to_string(latest.front().severity)) + " alert: " + title, 8000);
            if (tray_) tray_->showMessage("SentinelAI " + qs(to_string(latest.front().severity)) + " alert", title);
        }
        // Refresh only when data changed, so tables do not reset under the analyst's cursor.
        const std::int64_t marker = s.events * 31 + s.open_alerts * 7 + s.parse_failures + s.unread_notifications * 3;
        const int page = stack_->currentIndex();
        const bool live = page == 0 || page == 1;
        if (marker != last_marker_ && (live || page == 4)) refresh_current();
        else if (page == 0) refresh_current();
        last_marker_ = marker;
    } catch (const std::exception& e) {
        statusBar()->showMessage(QString("Refresh failed: ") + e.what(), 5000);
    }
}

void MainWindow::show_notifications() {
    QDialog dialog(this);
    dialog.setWindowTitle("Notification history");
    dialog.resize(720, 420);
    auto* layout = new QVBoxLayout(&dialog);
    auto* table = new DataTable({"Time", "Severity", "Alert", "State"}, "No notifications.");
    std::vector<TableModel::Row> rows;
    for (const auto& n : service_.store().notifications(500))
        rows.push_back({QString::number(n.id),
                        {qs(format_time(n.created)), qs(to_string(n.severity)), qs(n.title), n.read ? "read" : "new"},
                        static_cast<int>(n.severity)});
    table->set_rows(std::move(rows));
    layout->addWidget(table);
    dialog.exec();
    service_.store().mark_notifications_read();
    tick();
}

}  // namespace sentinel::ui
