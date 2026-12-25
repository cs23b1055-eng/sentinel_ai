#include "secrets.hpp"

#include <QProcess>
#include <QStandardPaths>

namespace sentinel::ui {
namespace {

const QStringList kAttributes{"application", "sentinelai", "purpose", "ai-api-key"};

QString tool() {
    const QString configured = qEnvironmentVariable("SENTINEL_SECRET_TOOL");
    return configured.isEmpty() ? QStandardPaths::findExecutable("secret-tool") : configured;
}

bool run(const QStringList& args, const QByteArray& input, QByteArray* output = nullptr) {
    if (tool().isEmpty()) return false;
    QProcess p;
    p.start(tool(), args);
    if (!p.waitForStarted(3000)) return false;
    p.write(input);
    p.closeWriteChannel();
    if (!p.waitForFinished(20000)) {  // the keyring may ask the user to unlock
        p.kill();
        p.waitForFinished(1000);
        return false;
    }
    if (output) *output = p.readAllStandardOutput();
    return p.exitStatus() == QProcess::NormalExit && p.exitCode() == 0;
}

}  // namespace

bool keyring_available() { return !tool().isEmpty(); }

bool store_api_key(const QString& key) {
    if (key.isEmpty()) return run(QStringList{"clear"} + kAttributes, {});
    return run(QStringList{"store", "--label=SentinelAI AI API key"} + kAttributes, key.toUtf8());
}

QString api_key() {
    const QString env = qEnvironmentVariable("SENTINEL_AI_API_KEY");
    if (!env.isEmpty()) return env;
    QByteArray out;
    return run(QStringList{"lookup"} + kAttributes, {}, &out) ? QString::fromUtf8(out).trimmed() : QString();
}

}  // namespace sentinel::ui
