#pragma once

#include <functional>
#include <QtGlobal>
#include <windows.h>

namespace portable {
using StartupSink = std::function<void(const char *, DWORD, DWORD)>;
inline thread_local StartupSink startupSink;

inline void startupStage(const char *stage, DWORD code = 0, DWORD detail = 0)
{
    if (startupSink)
        startupSink(stage, code, detail);
}

inline bool waitForTunnel(SC_HANDLE service, DWORD target, DWORD limitMs)
{
    const auto started = GetTickCount64();
    for (;;) {
        SERVICE_STATUS status{};
        if (!QueryServiceStatus(service, &status)) {
            startupStage("query-failed", GetLastError());
            return false;
        }
        if (status.dwCurrentState == target)
            return true;
        if (status.dwCurrentState == SERVICE_STOPPED) {
            startupStage("early-stop", status.dwWin32ExitCode, status.dwServiceSpecificExitCode);
            return false;
        }
        const auto elapsed = GetTickCount64() - started;
        if (elapsed >= limitMs) {
            startupStage("timeout", ERROR_TIMEOUT, status.dwCurrentState);
            return false;
        }
        Sleep(qMin<DWORD>(100, limitMs - DWORD(elapsed)));
    }
}
}
