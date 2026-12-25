#pragma once
#include <QString>

namespace sentinel::ui {

/// Renders the HTML report to an A4 PDF. Throws if the file cannot be written.
void write_pdf(const QString& html, const QString& path);

}  // namespace sentinel::ui
