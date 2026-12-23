#pragma once

#include <QCoreApplication>
#include <QNetworkInterface>
#include <QString>
#include "../client/core/utils/utilities.h"

namespace portable {
inline qint64 ownerPid = 0;

inline QString sessionId()
{
    return QString::number(ownerPid ? ownerPid : QCoreApplication::applicationPid());
}

inline QString daemonPath()
{
    return QStringLiteral("\\\\.\\pipe\\AmneziaPortable-WG-") + sessionId();
}

inline bool originalInUse()
{
    if (Utils::processIsRunning(QStringLiteral("AmneziaVPN.exe"), true)
        || Utils::processIsRunning(QStringLiteral("tun2socks.exe"), true))
        return true;
    for (const auto &adapter : QNetworkInterface::allInterfaces()) {
        if (adapter.flags().testFlag(QNetworkInterface::IsUp)
            && adapter.humanReadableName().compare(QStringLiteral("AmneziaVPN"), Qt::CaseInsensitive) == 0)
            return true;
    }
    return false;
}
}
