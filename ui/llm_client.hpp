#pragma once
#include <QNetworkAccessManager>
#include <QObject>
#include <functional>

#include "sentinel/ai/assistant.hpp"

namespace sentinel::ui {

/// Asynchronous HTTP transport for the AI providers. Redirects are never followed, so
/// credentials and evidence only go to the host the user configured.
class LlmClient : public QObject {
    Q_OBJECT
public:
    using Done = std::function<void(int status, const std::string& body, const QString& error)>;
    explicit LlmClient(QObject* parent = nullptr) : QObject(parent) {}
    void post(const HttpRequest& request, Done done, int timeout_ms = 180000);
    /// Download only, for indicator feeds: nothing is sent but the request itself.
    void get(const std::string& url, Done done, int timeout_ms = 30000);

private:
    void watch(class QNetworkReply* reply, Done done);
    QNetworkAccessManager network_;
};

}  // namespace sentinel::ui
