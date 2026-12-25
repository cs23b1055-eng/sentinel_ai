#include "common.hpp"

#include <QApplication>
#include <QPainter>
#include <QThread>
#include <algorithm>

namespace sentinel::ui {

QColor severity_color(Severity s) {
    switch (s) {
        case Severity::Critical: return QColor("#ff5d6c");
        case Severity::High: return QColor("#ff9f43");
        case Severity::Medium: return QColor("#f6d55c");
        case Severity::Low: return QColor("#4fc3f7");
        default: return QColor("#8a9bb0");
    }
}

void TableModel::set_rows(std::vector<Row> rows) {
    beginResetModel();
    rows_ = std::move(rows);
    endResetModel();
}

QVariant TableModel::data(const QModelIndex& index, int role) const {
    if (!index.isValid()) return {};
    const Row& r = rows_[static_cast<std::size_t>(index.row())];
    if (role == Qt::UserRole) return r.id;
    const QVariant v = r.cells.at(static_cast<std::size_t>(index.column()));
    if (role == Qt::DisplayRole) return v;
    if (role == Qt::ToolTipRole) return v.toString().toHtmlEscaped();  // log text must not render as rich text
    if (role == Qt::ForegroundRole && r.severity >= 0 && headers_[index.column()] == "Severity")
        return severity_color(static_cast<Severity>(r.severity));
    return {};
}

QVariant TableModel::headerData(int section, Qt::Orientation o, int role) const {
    if (o == Qt::Horizontal && role == Qt::DisplayRole) return headers_.value(section);
    return {};
}

DataTable::DataTable(const QStringList& headers, const QString& empty_text, QWidget* parent)
    : QTableView(parent), model_(new TableModel(headers, this)), proxy_(new QSortFilterProxyModel(this)), empty_text_(empty_text) {
    proxy_->setSourceModel(model_);
    setModel(proxy_);
    setSortingEnabled(true);
    sortByColumn(-1, Qt::AscendingOrder);
    setSelectionBehavior(QAbstractItemView::SelectRows);
    setEditTriggers(QAbstractItemView::NoEditTriggers);
    setAlternatingRowColors(true);
    setShowGrid(false);
    verticalHeader()->hide();
    horizontalHeader()->setStretchLastSection(true);
    horizontalHeader()->setDefaultSectionSize(140);
}

void DataTable::set_rows(std::vector<TableModel::Row> rows) {
    const QStringList selected = selected_ids();
    model_->set_rows(std::move(rows));
    for (int r = 0; r < proxy_->rowCount(); ++r)
        if (selected.contains(proxy_->index(r, 0).data(Qt::UserRole).toString()))
            selectionModel()->select(proxy_->index(r, 0), QItemSelectionModel::Select | QItemSelectionModel::Rows);
}

QString DataTable::current_id() const {
    const auto ids = selected_ids();
    return ids.isEmpty() ? QString() : ids.first();
}

QStringList DataTable::selected_ids() const {
    QStringList out;
    if (selectionModel())
        for (const auto& i : selectionModel()->selectedRows()) out << i.data(Qt::UserRole).toString();
    return out;
}

void DataTable::paintEvent(QPaintEvent* e) {
    QTableView::paintEvent(e);
    if (model_->rowCount() == 0) {
        QPainter p(viewport());
        p.setPen(QColor("#8a9bb0"));
        p.drawText(viewport()->rect().adjusted(20, 20, -20, -20), Qt::AlignCenter | Qt::TextWordWrap, empty_text_);
    }
}

bool guard(QWidget* parent, const std::function<void()>& action) {
    try {
        action();
        return true;
    } catch (const std::exception& e) {
        QMessageBox box(QMessageBox::Warning, "SentinelAI", QString(), QMessageBox::Ok, parent);
        box.setTextFormat(Qt::PlainText);
        box.setText(QString::fromUtf8(e.what()));
        box.exec();
        return false;
    }
}

namespace {
std::vector<QThread*>& workers() {
    static std::vector<QThread*> v;
    return v;
}
}  // namespace

void run_in_background(QWidget* owner, std::function<QString()> work, std::function<void(const QString&)> done) {
    auto result = std::make_shared<std::pair<QString, QString>>();  // value, error
    QThread* t = QThread::create([work = std::move(work), result] {
        try {
            result->first = work();
        } catch (const std::exception& e) {
            result->second = QString::fromUtf8(e.what());
        }
    });
    workers().push_back(t);
    QApplication::setOverrideCursor(Qt::BusyCursor);
    QObject::connect(t, &QThread::finished, owner, [t, result, owner, done = std::move(done)] {
        QApplication::restoreOverrideCursor();
        std::erase(workers(), t);
        t->deleteLater();
        if (!result->second.isEmpty()) guard(owner, [&] { throw std::runtime_error(result->second.toStdString()); });
        else done(result->first);
    });
    t->start();
}

void wait_for_background() {
    for (QThread* t : workers()) t->wait();
}

}  // namespace sentinel::ui
