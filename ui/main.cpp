#include <spdlog/spdlog.h>

#include <QApplication>
#include <QCommandLineParser>
#include <QDir>
#include <QStandardPaths>

#include "main_window.hpp"

int main(int argc, char** argv) {
    QApplication app(argc, argv);
    QApplication::setApplicationName("SentinelAI");
    QApplication::setApplicationVersion("0.1.0");
    app.setStyle("Fusion");
    QCommandLineParser args;
    args.setApplicationDescription("SentinelAI security monitoring and investigation");
    args.addHelpOption();
    args.addVersionOption();
    const QCommandLineOption db_option("db", "Database file to use.", "path");
    args.addOption(db_option);
    args.process(app);

    QString path = args.value(db_option);
    if (path.isEmpty()) {
        const QString dir = QStandardPaths::writableLocation(QStandardPaths::AppDataLocation);
        QDir().mkpath(dir);
        path = dir + "/sentinel.db";
    }
    try {
        sentinel::SentinelService service(path.toStdString());
        sentinel::ui::apply_theme(service);
        for (;;) {
            auto session = sentinel::ui::sign_in(service);
            if (!session) return 0;
            sentinel::ui::MainWindow window(service, *session);
            service.start();
            window.show();
            QApplication::exec();
            sentinel::ui::wait_for_background();
            service.stop();
            if (!window.signed_out()) return 0;
        }
    } catch (const std::exception& e) {
        spdlog::critical("{}", e.what());
        QMessageBox::critical(nullptr, "SentinelAI", QString::fromUtf8(e.what()));
        return 1;
    }
}
