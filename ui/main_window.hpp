#pragma once
#include <QListWidget>
#include <QMainWindow>
#include <QPushButton>
#include <QStackedWidget>
#include <QSystemTrayIcon>
#include <vector>

#include "common.hpp"

namespace sentinel::ui {

class MainWindow : public QMainWindow {
    Q_OBJECT
public:
    MainWindow(SentinelService& service, Session session);
    void show_page(int index);
    int page_count() const { return static_cast<int>(pages_.size()); }
    bool signed_out() const { return signed_out_; }
    /// Signs out if there has been no keyboard or mouse input for the session idle limit.
    void expire_if_idle(TimeMs now);

protected:
    bool eventFilter(QObject* watched, QEvent* event) override;

private:
    void tick();
    void refresh_current();
    void show_notifications();

    SentinelService& service_;
    Session session_;
    Context context_;
    QListWidget* nav_;
    QStackedWidget* stack_;
    QPushButton* bell_;
    QSystemTrayIcon* tray_ = nullptr;
    std::vector<Page*> pages_;
    std::int64_t last_notification_ = 0;
    std::int64_t last_marker_ = -1;
    bool signed_out_ = false;
};

/// Sign-in (or first-run administrator creation). Returns nullopt if cancelled.
std::optional<Session> sign_in(SentinelService& service);
void apply_theme(SentinelService& service);

}  // namespace sentinel::ui
