#pragma once

#include <windows.h>
#include <sddl.h>
#include <QScopeGuard>
#include <QString>
#include <QUuid>

namespace portable {
class TunnelConfig
{
    Q_DISABLE_COPY_MOVE(TunnelConfig)
public:
    TunnelConfig() = default;
    ~TunnelConfig()
    {
        if (view) {
            SecureZeroMemory(view, bytes);
            UnmapViewOfFile(view);
        }
        if (ack)
            CloseHandle(ack);
        if (mapping)
            CloseHandle(mapping);
    }

    bool received() const
    {
        return ack && WaitForSingleObject(ack, 0) == WAIT_OBJECT_0;
    }

    QString commandLine(const QString &exe, const QString &config)
    {
        if (mapping || config.isEmpty() || config.size() >= capacity || config.contains(QChar::Null))
            return {};
        const QString token = QUuid::createUuid().toString(QUuid::WithoutBraces);
        PSECURITY_DESCRIPTOR descriptor = nullptr;
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
                L"D:P(A;;0x4;;;SY)", SDDL_REVISION_1, &descriptor, nullptr))
            return {};
        auto release = qScopeGuard([&] { LocalFree(descriptor); });
        SECURITY_ATTRIBUTES attributes{sizeof(SECURITY_ATTRIBUTES), descriptor, FALSE};
        const auto objectName = name(token).toStdWString();
        mapping = CreateFileMappingW(INVALID_HANDLE_VALUE, &attributes, PAGE_READWRITE, 0,
                                     bytes, objectName.c_str());
        if (!mapping || GetLastError() == ERROR_ALREADY_EXISTS)
            return {};
        view = MapViewOfFile(mapping, FILE_MAP_WRITE, 0, 0, bytes);
        if (!view)
            return {};
        PSECURITY_DESCRIPTOR eventAcl = nullptr;
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
                L"D:P(A;;0x2;;;SY)", SDDL_REVISION_1, &eventAcl, nullptr))
            return {};
        auto freeAcl = qScopeGuard([&] { LocalFree(eventAcl); });
        attributes.lpSecurityDescriptor = eventAcl;
        const auto eventName = objectName + L"-received";
        ack = CreateEventW(&attributes, TRUE, FALSE, eventName.c_str());
        if (!ack || GetLastError() == ERROR_ALREADY_EXISTS)
            return {};
        memcpy(view, config.utf16(), config.size() * sizeof(wchar_t));
        return QStringLiteral("\"") + exe + QStringLiteral("\" tunneldaemon ") + token;
    }

    static QString receive(const QString &token)
    {
        const QUuid id(token);
        if (id.isNull() || id.toString(QUuid::WithoutBraces) != token)
            return {};
        HANDLE handle = OpenFileMappingW(FILE_MAP_READ, FALSE, name(token).toStdWString().c_str());
        if (!handle)
            return {};
        auto close = qScopeGuard([&] { CloseHandle(handle); });
        const auto config = read(handle);
        if (!config.startsWith(QStringLiteral("[Interface]")))
            return {};
        const auto eventName = name(token).toStdWString() + L"-received";
        HANDLE signal = OpenEventW(EVENT_MODIFY_STATE, FALSE, eventName.c_str());
        if (!signal)
            return {};
        auto closeSignal = qScopeGuard([&] { CloseHandle(signal); });
        if (!SetEvent(signal))
            return {};
        return config;
    }

private:
    static QString name(const QString &token)
    {
        return QStringLiteral("Global\\AmneziaPortable-AWG-") + token;
    }

    static QString read(HANDLE handle)
    {
        auto data = static_cast<const wchar_t *>(MapViewOfFile(handle, FILE_MAP_READ, 0, 0, bytes));
        if (!data)
            return {};
        auto unmap = qScopeGuard([&] { UnmapViewOfFile(data); });
        const auto length = wcsnlen(data, capacity);
        if (length == capacity)
            return {};
        return QString::fromWCharArray(data, length);
    }

    static constexpr DWORD capacity = 1024 * 1024;
    static constexpr DWORD bytes = capacity * sizeof(wchar_t);
    HANDLE ack = nullptr;
    HANDLE mapping = nullptr;
    void *view = nullptr;
};
}
