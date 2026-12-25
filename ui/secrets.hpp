#pragma once
#include <QString>

namespace sentinel::ui {

/// AI API key storage in the desktop keyring (Secret Service, through `secret-tool`).
/// The key is passed on standard input, never on a command line, and never written by us.
bool keyring_available();
bool store_api_key(const QString& key);  ///< an empty key removes the entry
/// SENTINEL_AI_API_KEY if set, otherwise the keyring entry, otherwise empty.
QString api_key();

}  // namespace sentinel::ui
