#pragma once
struct Logger {
    Logger(const char *) {}
    Logger &debug() { return *this; }
    Logger &warning() { return *this; }
    Logger &error() { return *this; }
    template<class T> Logger &operator<<(const T &) { return *this; }
};
