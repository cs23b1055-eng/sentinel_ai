# Changelog

## 0.1.0 (unreleased) - 2026-12-19
First implementation: collectors, parser, detection rules, scoring, IOC matching, anomaly model,
SQLite storage, accounts and audit log, incidents, reports, AI assistant, Qt desktop app, CLI,
tests and Linux packaging.

Fixed during development: anomaly model missed values far outside the training range; login
frequency threshold raised from 10 to 20 after false positives on ordinary synthetic users;
synthetic baseline no longer signs users in overnight.

Added: decision tree and clustering views, indicator feeds, keyring storage for the AI key,
optional SQLCipher encryption, pkexec parsing, exact event counts in AI evidence, local model
script, HOW_TO_RUN.txt, GUI workflow tests.

Fixed: importing a file dropped a last line that had no newline.
