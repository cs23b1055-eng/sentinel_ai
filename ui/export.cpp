#include "export.hpp"

#include <QFileInfo>
#include <QPageSize>
#include <QPdfWriter>
#include <QTextDocument>
#include <stdexcept>

namespace sentinel::ui {

void write_pdf(const QString& html, const QString& path) {
    QTextDocument doc;
    doc.setHtml(html);
    {
        QPdfWriter pdf(path);
        pdf.setPageSize(QPageSize(QPageSize::A4));
        doc.print(&pdf);
    }
    if (QFileInfo(path).size() == 0) throw std::runtime_error("cannot write " + path.toStdString());
}

}  // namespace sentinel::ui
