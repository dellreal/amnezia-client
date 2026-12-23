#pragma once

#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <QDeadlineTimer>
#include <QDebug>
#include <QScopeGuard>
#include <functional>

inline bool assignTunAddress(const QString &alias, const QString &address, NET_LUID luid,
                             const std::function<bool()> &cancelled, int timeout = 10000)
{
    QDeadlineTimer deadline(timeout, Qt::PreciseTimer);
    MIB_UNICASTIPADDRESS_ROW requested;
    InitializeUnicastIpAddressEntry(&requested);
    requested.InterfaceLuid = luid;
    requested.Address.si_family = AF_INET;
    if (!luid.Value || inet_pton(AF_INET, address.toLatin1().constData(), &requested.Address.Ipv4.sin_addr) != 1)
        return false;
    requested.OnLinkPrefixLength = 32;
    requested.ValidLifetime = requested.PreferredLifetime = 0xffffffff;
    requested.DadState = IpDadStatePreferred;

    HANDLE event = CreateEvent(nullptr, FALSE, FALSE, nullptr);
    if (!event) {
        qCritical() << "TUN event creation failed" << GetLastError();
        return false;
    }
    auto closeEvent = qScopeGuard([event] { CloseHandle(event); });
    HANDLE subscription = nullptr;
    auto wake = [](void *handle, MIB_UNICASTIPADDRESS_ROW *, MIB_NOTIFICATION_TYPE) { SetEvent(handle); };
    DWORD result = NotifyUnicastIpAddressChange(AF_INET, wake, event, FALSE, &subscription);
    if (result != NO_ERROR) {
        qCritical() << "TUN subscription failed" << result;
        return false;
    }
    auto unsubscribe = qScopeGuard([&] {
        const DWORD status = CancelMibChangeNotify2(subscription);
        if (status != NO_ERROR) {
            closeEvent.dismiss();
            qCritical() << "TUN unsubscribe failed" << status;
        }
    });
    auto current = [&] {
        NET_LUID actual{};
        return ConvertInterfaceAliasToLuid(reinterpret_cast<const wchar_t *>(alias.utf16()), &actual) == NO_ERROR
                && actual.Value == luid.Value;
    };
    if (cancelled() || !current())
        return false;
    result = CreateUnicastIpAddressEntry(&requested);
    if (result != NO_ERROR && result != ERROR_OBJECT_ALREADY_EXISTS) {
        qCritical() << "TUN address creation failed" << result;
        return false;
    }
    auto rollback = qScopeGuard([&] {
        if (result == NO_ERROR) {
            const DWORD status = DeleteUnicastIpAddressEntry(&requested);
            if (status != NO_ERROR && status != ERROR_NOT_FOUND)
                qWarning() << "TUN address rollback failed" << status;
        }
    });
    for (;;) {
        if (cancelled() || !current())
            return false;
        auto row = requested;
        DWORD status = GetUnicastIpAddressEntry(&row);
        if (status == NO_ERROR && row.DadState == IpDadStatePreferred && row.OnLinkPrefixLength == 32
            && row.ValidLifetime && row.PreferredLifetime && !row.SkipAsSource) {
            rollback.dismiss();
            return true;
        }
        if (status != NO_ERROR && status != ERROR_NOT_FOUND) {
            qCritical() << "TUN address query failed" << status;
            return false;
        }
        if (deadline.hasExpired()) {
            qCritical() << "TUN address readiness timeout" << status << row.DadState;
            return false;
        }
        if (WaitForSingleObject(event, static_cast<DWORD>(qMin<qint64>(100, deadline.remainingTime()))) == WAIT_FAILED) {
            qCritical() << "TUN wait failed" << GetLastError();
            return false;
        }
    }
}
