#include <QCoreApplication>
#include <QDir>
#include <QFileInfo>
#include <QScopeGuard>
#include <QWinEventNotifier>
#include <windows.h>
#include "../../common/portableSession.h"
#include "localserver.h"
#include "logger.h"
#include "platforms/windows/daemon/windowsdaemontunnel.h"

int main(int argc, char **argv)
{
    QCoreApplication app(argc, argv);
    const auto args = app.arguments();
    if (args.size() != 3)
        return 1;
    if (args.at(1) == QStringLiteral("tunneldaemon")) {
        auto tokens = args.mid(1);
        WindowsDaemonTunnel tunnel;
        return tunnel.run(tokens);
    }
    if (args.at(1) != QStringLiteral("--portable") || portable::originalInUse())
        return 1;
    const DWORD pid = args.at(2).toUInt();
    HANDLE owner = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, pid);
    if (!owner)
        return 1;
    auto close = qScopeGuard([owner] { CloseHandle(owner); });
    wchar_t image[32768];
    DWORD size = DWORD(std::size(image));
    const QString gui = app.applicationDirPath() + QStringLiteral("/AmneziaPortable.exe");
    if (!QueryFullProcessImageNameW(owner, 0, image, &size)
        || QFileInfo(QString::fromWCharArray(image, size)) != QFileInfo(gui))
        return 1;
    portable::ownerPid = pid;
    QWinEventNotifier monitor(owner);
    QObject::connect(&monitor, &QWinEventNotifier::activated, &app, &QCoreApplication::quit);
    Utils::initializePath(Logger::systemLogDir());
    LocalServer server;
    return app.exec();
}
