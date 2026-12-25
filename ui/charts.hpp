#pragma once
#include <QColor>
#include <QString>
#include <QWidget>
#include <vector>

namespace sentinel::ui {

struct Bar {
    QString label;
    double value = 0;
    QColor color;
};

/// Minimal bar chart painted from real values; horizontal or vertical.
class BarChart : public QWidget {
    Q_OBJECT
public:
    BarChart(QString title, bool horizontal, QWidget* parent = nullptr);
    void set_bars(std::vector<Bar> bars);

protected:
    void paintEvent(QPaintEvent*) override;

private:
    QString title_;
    bool horizontal_;
    std::vector<Bar> bars_;
};

}  // namespace sentinel::ui
