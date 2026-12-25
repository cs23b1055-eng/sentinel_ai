#include "charts.hpp"

#include <QPainter>
#include <algorithm>

namespace sentinel::ui {

BarChart::BarChart(QString title, bool horizontal, QWidget* parent)
    : QWidget(parent), title_(std::move(title)), horizontal_(horizontal) {
    setMinimumSize(260, 190);
}

void BarChart::set_bars(std::vector<Bar> bars) {
    bars_ = std::move(bars);
    update();
}

void BarChart::paintEvent(QPaintEvent*) {
    QPainter p(this);
    p.setRenderHint(QPainter::Antialiasing);
    const QColor text = palette().color(QPalette::WindowText);
    p.setPen(text);
    QFont bold = font();
    bold.setBold(true);
    p.setFont(bold);
    p.drawText(QRect(8, 4, width() - 16, 22), Qt::AlignLeft | Qt::AlignVCenter, title_);
    p.setFont(font());
    const QRect area = rect().adjusted(8, 32, -8, -8);
    double max = 0;
    for (const auto& b : bars_) max = std::max(max, b.value);
    if (max <= 0) {
        p.setPen(QColor("#8a9bb0"));
        p.drawText(area, Qt::AlignCenter, "No data yet");
        return;
    }
    const int n = static_cast<int>(bars_.size());
    if (horizontal_) {
        const int row = std::min(30, area.height() / n);
        const int label = std::min(230, area.width() / 2);
        for (int i = 0; i < n; ++i) {
            const Bar& b = bars_[static_cast<std::size_t>(i)];
            const int y = area.top() + i * row;
            p.setPen(text);
            p.drawText(QRect(area.left(), y, label - 6, row), Qt::AlignVCenter,
                       p.fontMetrics().elidedText(b.label, Qt::ElideRight, label - 6));
            const int w = static_cast<int>((area.width() - label - 46) * b.value / max);
            p.fillRect(QRect(area.left() + label, y + 4, std::max(1, w), row - 8), b.color);
            p.drawText(QRect(area.left() + label + w + 6, y, 44, row), Qt::AlignVCenter, QString::number(b.value));
        }
        return;
    }
    const double slot = static_cast<double>(area.width()) / n;
    const int base = area.bottom() - 16;
    for (int i = 0; i < n; ++i) {
        const Bar& b = bars_[static_cast<std::size_t>(i)];
        const int h = static_cast<int>((base - area.top() - 14) * b.value / max);
        const int x = area.left() + static_cast<int>(i * slot);
        p.fillRect(QRectF(x + 1, base - h, std::max(1.0, slot - 3), h), b.color);
        p.setPen(text);
        if (!b.label.isEmpty()) p.drawText(QRect(std::max(0, x - 20), base + 2, 50, 14), Qt::AlignCenter, b.label);
    }
    p.drawText(QRect(area.left(), area.top() - 8, area.width(), 18), Qt::AlignRight, "peak " + QString::number(max));
}

}  // namespace sentinel::ui
