#include "llm_client.hpp"

#include <QNetworkReply>
#include <QNetworkRequest>

namespace sentinel::ui {

void LlmClient::post(const HttpRequest& request, Done done, int timeout_ms) {
    QNetworkRequest r(QUrl(QString::fromStdString(request.url)));
    for (const auto& [k, v] : request.headers) r.setRawHeader(QByteArray::fromStdString(k), QByteArray::fromStdString(v));
    r.setAttribute(QNetworkRequest::RedirectPolicyAttribute, QNetworkRequest::ManualRedirectPolicy);
    r.setTransferTimeout(timeout_ms);
    watch(network_.post(r, QByteArray::fromStdString(request.body)), std::move(done));
}

void LlmClient::get(const std::string& url, Done done, int timeout_ms) {
    QNetworkRequest r(QUrl(QString::fromStdString(url)));
    r.setAttribute(QNetworkRequest::RedirectPolicyAttribute, QNetworkRequest::ManualRedirectPolicy);
    r.setTransferTimeout(timeout_ms);
    watch(network_.get(r), std::move(done));
}

void LlmClient::watch(QNetworkReply* reply, Done done) {
    // Cap the reply so a broken endpoint cannot exhaust memory.
    connect(reply, &QNetworkReply::downloadProgress, reply, [reply](qint64 received, qint64) {
        if (received > 4 * 1024 * 1024) reply->abort();
    });
    connect(reply, &QNetworkReply::finished, this, [reply, done = std::move(done)] {
        const int status = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
        done(status, reply->readAll().toStdString(), status == 0 ? reply->errorString() : QString());
        reply->deleteLater();
    });
}

}  // namespace sentinel::ui
