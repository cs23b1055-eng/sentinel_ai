#pragma once
#include <QAbstractTableModel>
#include <QColor>
#include <QHeaderView>
#include <QLabel>
#include <QMessageBox>
#include <QSortFilterProxyModel>
#include <QTableView>
#include <QWidget>
#include <functional>
#include <vector>

#include "sentinel/core/service.hpp"

namespace sentinel::ui {

inline QString qs(const std::string& s) { return QString::fromStdString(s); }
QColor severity_color(Severity s);

/// Read-only table rows with a hidden identifier and optional severity colouring.
class TableModel : public QAbstractTableModel {
    Q_OBJECT
public:
    struct Row {
        QString id;
        std::vector<QVariant> cells;
        int severity = -1;
    };
    TableModel(QStringList headers, QObject* parent = nullptr) : QAbstractTableModel(parent), headers_(std::move(headers)) {}
    void set_rows(std::vector<Row> rows);
    int rowCount(const QModelIndex& parent = {}) const override { return parent.isValid() ? 0 : static_cast<int>(rows_.size()); }
    int columnCount(const QModelIndex& parent = {}) const override { return parent.isValid() ? 0 : static_cast<int>(headers_.size()); }
    QVariant data(const QModelIndex& index, int role) const override;
    QVariant headerData(int section, Qt::Orientation o, int role) const override;

private:
    QStringList headers_;
    std::vector<Row> rows_;
};

/// Sortable table with an empty-state message and a selection that survives refreshes.
class DataTable : public QTableView {
    Q_OBJECT
public:
    DataTable(const QStringList& headers, const QString& empty_text, QWidget* parent = nullptr);
    void set_rows(std::vector<TableModel::Row> rows);
    QString current_id() const;
    QStringList selected_ids() const;

protected:
    void paintEvent(QPaintEvent* e) override;

private:
    TableModel* model_;
    QSortFilterProxyModel* proxy_;
    QString empty_text_;
};

struct Context {
    SentinelService& service;
    Session& session;
    QWidget* window;
    std::function<void(const QString&)> notify;  ///< status bar success message
};

/// Runs `action`, showing any failure to the user. Returns false on failure.
bool guard(QWidget* parent, const std::function<void()>& action);

/// Runs `work` off the GUI thread with a private copy of the session; `done` runs on the GUI thread.
void run_in_background(QWidget* owner, std::function<QString()> work, std::function<void(const QString&)> done);
void wait_for_background();

class Page : public QWidget {
public:
    explicit Page(Context& ctx) : ctx_(ctx) {}
    virtual void refresh() {}

protected:
    Context& ctx_;
};

Page* make_dashboard_page(Context& ctx);
Page* make_live_page(Context& ctx);
Page* make_events_page(Context& ctx);
Page* make_rules_page(Context& ctx);
Page* make_alerts_page(Context& ctx, std::function<void(const QString&)> open_assistant);
Page* make_incidents_page(Context& ctx);
Page* make_intel_page(Context& ctx);
Page* make_assistant_page(Context& ctx, std::function<void(std::function<void(const QString&)>)> register_select);
Page* make_reports_page(Context& ctx);
Page* make_audit_page(Context& ctx);
Page* make_settings_page(Context& ctx);

}  // namespace sentinel::ui
