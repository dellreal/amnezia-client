#pragma once

#include "portableStartup.h"
#include <QByteArray>
#include <QScopeGuard>
#include <QString>

namespace portable {
inline QString tunnelRequest(const wchar_t *name, const QString &command, DWORD timeoutMs = 5000)
{
    const auto start = GetTickCount64();
    HANDLE pipe = CreateFileW(name, GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
                              FILE_FLAG_OVERLAPPED, nullptr);
    if (pipe == INVALID_HANDLE_VALUE) {
        startupStage("pipe-open", GetLastError());
        return {};
    }
    auto close = qScopeGuard([&] { CloseHandle(pipe); });
    HANDLE event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!event) {
        startupStage("pipe-event", GetLastError());
        return {};
    }
    auto release = qScopeGuard([&] { CloseHandle(event); });
    auto transfer = [&](bool writing, char *buffer, DWORD size, DWORD &count) {
        const auto elapsed = GetTickCount64() - start;
        if (elapsed >= timeoutMs) {
            startupStage("pipe-timeout", ERROR_TIMEOUT, writing);
            return false;
        }
        OVERLAPPED operation{};
        operation.hEvent = event;
        ResetEvent(event);
        const BOOL done = writing ? WriteFile(pipe, buffer, size, &count, &operation)
                                  : ReadFile(pipe, buffer, size, &count, &operation);
        if (!done) {
            const DWORD ioError = GetLastError();
            if (ioError != ERROR_IO_PENDING) {
                startupStage("pipe-io", ioError, writing);
                return false;
            }
            const auto wait = WaitForSingleObject(event, timeoutMs - DWORD(elapsed));
            if (wait != WAIT_OBJECT_0) {
                const DWORD error = wait == WAIT_TIMEOUT ? ERROR_TIMEOUT : GetLastError();
                CancelIoEx(pipe, &operation);
                GetOverlappedResult(pipe, &operation, &count, TRUE);
                startupStage("pipe-timeout", error, writing);
                return false;
            }
        }
        if (!done && !GetOverlappedResult(pipe, &operation, &count, FALSE)) {
            startupStage("pipe-io", GetLastError(), writing);
            return false;
        }
        return count != 0;
    };
    QByteArray message = command.toLocal8Bit();
    while (!message.endsWith("\n\n"))
        message.append('\n');
    DWORD count = 0;
    if (!transfer(true, message.data(), DWORD(message.size()), count) || count != message.size())
        return {};
    QByteArray reply;
    while (!reply.endsWith("\n\n")) {
        char buffer[8192];
        if (!transfer(false, buffer, sizeof(buffer), count))
            return {};
        reply.append(buffer, count);
    }
    return QString::fromUtf8(reply).trimmed();
}
}
