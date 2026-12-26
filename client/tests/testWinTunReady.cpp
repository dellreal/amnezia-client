#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <aclapi.h>
#include <future>
#include "../platforms/windows/daemon/appSplitPolicy.h"
#include <QtTest>
#include <QScopeGuard>
#include "ipcserverprocess.h"

QString Utils::openVpnExecPath() { return {}; }
QString Utils::wireguardExecPath() { return {}; }
QString Utils::certUtilPath() { return {}; }
QString Utils::tun2socksPath() { return QCoreApplication::applicationFilePath(); }
bool Utils::killProcessByName(const QString &) { qFatal("Unexpected name-based stop"); return false; }


namespace {
DWORD created = ERROR_OBJECT_ALREADY_EXISTS;
MIB_UNICASTIPADDRESS_ROW live{};
PUNICAST_IPADDRESS_CHANGE_CALLBACK callback;
void *context;
bool notify, present, cancelled, removed, late;
int reads;
DWORD fakeAlias(const wchar_t *, NET_LUID *id) { id->Value = 10; return NO_ERROR; }
DWORD fakeSubscribe(ADDRESS_FAMILY, PUNICAST_IPADDRESS_CHANGE_CALLBACK fn, void *ctx, BOOLEAN, HANDLE *handle)
{
    callback = fn;
    context = ctx;
    *handle = ctx;
    return NO_ERROR;
}
DWORD fakeCancel(HANDLE)
{
    if (late) callback(context, &live, MibAddInstance);
    callback = nullptr;
    return NO_ERROR;
}
DWORD fakeCreate(MIB_UNICASTIPADDRESS_ROW *row)
{
    if (notify) callback(context, row, removed ? MibDeleteInstance : MibAddInstance);
    return created;
}
DWORD fakeRead(MIB_UNICASTIPADDRESS_ROW *row)
{
    ++reads;
    if (!present || row->InterfaceLuid.Value != live.InterfaceLuid.Value ||
        row->Address.Ipv4.sin_addr.s_addr != live.Address.Ipv4.sin_addr.s_addr) return ERROR_NOT_FOUND;
    *row = live;
    return NO_ERROR;
}
DWORD fakeDelete(MIB_UNICASTIPADDRESS_ROW *) { removed = true; return NO_ERROR; }
}
#define ConvertInterfaceAliasToLuid fakeAlias
#define NotifyUnicastIpAddressChange fakeSubscribe
#define CancelMibChangeNotify2 fakeCancel
#define CreateUnicastIpAddressEntry fakeCreate
#define GetUnicastIpAddressEntry fakeRead
#define DeleteUnicastIpAddressEntry fakeDelete
#include "winTunReady.h"

namespace {
HANDLE reader = nullptr;
QString localName(const wchar_t *name);
HANDLE signalWriter = nullptr;
bool denyAck = false;
HANDLE createTestEvent(SECURITY_ATTRIBUTES *security, BOOL manual, BOOL initial, const wchar_t *name)
{
    const auto local = localName(name).toStdWString();
    HANDLE handle = CreateEventW(security, manual, initial, local.c_str());
    const DWORD error = GetLastError();
    if (handle && !DuplicateHandle(GetCurrentProcess(), handle, GetCurrentProcess(), &signalWriter,
                                   EVENT_MODIFY_STATE, FALSE, 0))
        qFatal("Cannot duplicate test event");
    SetLastError(error);
    return handle;
}
HANDLE openTestEvent(DWORD access, BOOL inherit, const wchar_t *)
{
    HANDLE copy = nullptr;
    if (!denyAck)
        DuplicateHandle(GetCurrentProcess(), signalWriter, GetCurrentProcess(), &copy, access, inherit, 0);
    return copy;
}
DWORD serviceState = SERVICE_STOPPED;
BOOL WINAPI testQueryStatus(SC_HANDLE, LPSERVICE_STATUS status)
{
    if (!serviceState) {
        SetLastError(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    status->dwCurrentState = serviceState;
    status->dwWin32ExitCode = ERROR_SERVICE_SPECIFIC_ERROR;
    status->dwServiceSpecificExitCode = 3;
    return TRUE;
}
bool useReader = false;
bool systemReadOnly = false;
QString localName(const wchar_t *name)
{
    return QString::fromWCharArray(name).replace(QStringLiteral("Global\\"), QStringLiteral("Local\\"));
}
HANDLE createTestMapping(HANDLE file, SECURITY_ATTRIBUTES *security, DWORD protection,
                         DWORD high, DWORD low, const wchar_t *name)
{
    PACL acl = nullptr;
    BOOL present = FALSE, defaulted = FALSE;
    void *entry = nullptr;
    if (security && GetSecurityDescriptorDacl(security->lpSecurityDescriptor, &present, &acl, &defaulted)
        && present && acl && acl->AceCount == 1 && GetAce(acl, 0, &entry)) {
        auto ace = static_cast<ACCESS_ALLOWED_ACE *>(entry);
        systemReadOnly = ace->Header.AceType == ACCESS_ALLOWED_ACE_TYPE && ace->Mask == FILE_MAP_READ
                         && IsWellKnownSid(&ace->SidStart, WinLocalSystemSid);
    }
    auto local = localName(name).toStdWString();
    HANDLE handle = CreateFileMappingW(file, security, protection, high, low, local.c_str());
    DWORD error = GetLastError();
    if (handle && !DuplicateHandle(GetCurrentProcess(), handle, GetCurrentProcess(), &reader,
                                   FILE_MAP_READ, FALSE, 0))
        qFatal("Cannot duplicate test mapping");
    SetLastError(error);
    return handle;
}
HANDLE openTestMapping(DWORD access, BOOL inherit, const wchar_t *name)
{
    if (useReader) {
        HANDLE copy = nullptr;
        if (DuplicateHandle(GetCurrentProcess(), reader, GetCurrentProcess(), &copy, access, inherit, 0))
            return copy;
        return nullptr;
    }
    return OpenFileMappingW(access, inherit, localName(name).toStdWString().c_str());
}
}
#define QueryServiceStatus testQueryStatus
#include "../platforms/windows/daemon/portableStartup.h"
#undef QueryServiceStatus
#include "../platforms/windows/daemon/portablePipe.h"
#define CreateEventW createTestEvent
#define OpenEventW openTestEvent
#define CreateFileMappingW createTestMapping
#define OpenFileMappingW openTestMapping
#include "../platforms/windows/daemon/portableTunnelConfig.h"
#undef OpenEventW
#undef CreateEventW
#undef OpenFileMappingW
#undef CreateFileMappingW

class WinTunReadyTest : public QObject
{
    Q_OBJECT
    bool run()
    {
        return assignTunAddress(QStringLiteral("test"), QStringLiteral("192.0.2.1"), NET_LUID{10}, [] { return cancelled; }, 25);
    }
private slots:
    void init()
    {
        live = {};
        live.InterfaceLuid.Value = 10;
        live.Address.si_family = AF_INET;
        inet_pton(AF_INET, "192.0.2.1", &live.Address.Ipv4.sin_addr);
        live.OnLinkPrefixLength = 32;
        live.DadState = IpDadStatePreferred;
        live.ValidLifetime = live.PreferredLifetime = 100;
        created = ERROR_OBJECT_ALREADY_EXISTS;
        present = true;
        notify = cancelled = removed = late = false;
        reads = 0;
    }
    void childOwnership()
    {
        auto launch = [](IpcServerProcess &child) {
            const auto name = QStringLiteral("amn-") + QUuid::createUuid().toString(QUuid::WithoutBraces);
            child.setProgram(amnezia::PermittedProcess::Tun2Socks);
            child.setArguments({"-device", "tun://" + name, "-proxy", "socks5://localhost"});
            child.start();
            return name;
        };
        IpcServerProcess first, second;
        const auto oldName = launch(first);
        const auto newName = launch(second);
        QVERIFY(first.ownsTun(oldName));
        QVERIFY(second.ownsTun(newName));
        QVERIFY(!first.ownsTun(newName));
        QByteArray a, b;
        QTRY_VERIFY_WITH_TIMEOUT((a += first.readAllStandardOutput()).size() >= int(sizeof(DWORD)), 2000);
        QTRY_VERIFY_WITH_TIMEOUT((b += second.readAllStandardOutput()).size() >= int(sizeof(DWORD)), 2000);
        DWORD oldPid = 0, newPid = 0;
        memcpy(&oldPid, a.constData(), sizeof(DWORD));
        memcpy(&newPid, b.constData(), sizeof(DWORD));
        qInfo() << "Test children" << oldPid << newPid;
        QVERIFY(oldPid && newPid && oldPid != newPid);
        HANDLE oldHandle = OpenProcess(SYNCHRONIZE, FALSE, oldPid);
        HANDLE newHandle = OpenProcess(SYNCHRONIZE, FALSE, newPid);
        auto cleanup = qScopeGuard([&] {
            if (oldHandle) CloseHandle(oldHandle);
            if (newHandle) CloseHandle(newHandle);
        });
        QVERIFY(oldHandle && newHandle);
        first.stopTunnel();
        first.stopTunnel();
        QCOMPARE(WaitForSingleObject(oldHandle, 1000), DWORD(WAIT_OBJECT_0));
        QCOMPARE(WaitForSingleObject(newHandle, 0), DWORD(WAIT_TIMEOUT));
        second.stopTunnel();
        QCOMPARE(WaitForSingleObject(newHandle, 1000), DWORD(WAIT_OBJECT_0));
    }
    void existingWithoutEvent() { QVERIFY(run()); }
    void earlyEvent() { notify = true; QVERIFY(run()); }
    void deletion() { notify = removed = true; present = false; QVERIFY(!run()); }
    void differentInterface() { notify = true; live.InterfaceLuid.Value++; QVERIFY(!run()); }
    void differentAddress() { notify = true; live.Address.Ipv4.sin_addr.s_addr++; QVERIFY(!run()); }
    void tentative() { notify = true; live.DadState = IpDadStateTentative; QVERIFY(!run()); }
    void duplicate() { notify = true; live.DadState = IpDadStateDuplicate; QVERIFY(!run()); }
    void wrongPrefix() { notify = true; live.OnLinkPrefixLength = 24; QVERIFY(!run()); }
    void cancel() { notify = cancelled = true; QVERIFY(!run()); QVERIFY(!removed); }
    void timeout()
    {
        created = NO_ERROR;
        present = false;
        QElapsedTimer clock;
        clock.start();
        QVERIFY(!run());
        QVERIFY(clock.elapsed() >= 20);
        QVERIFY(reads >= 2);
        QVERIFY(removed);
    }
    void protectedAwgConfig()
    {
        const QString config = QStringLiteral("[Interface]\nPrivateKey = synthetic\n[Peer]\nPresharedKey = dummy\n");
        const QString exe = QStringLiteral("C:/Test Folder/helper.exe");
        auto cleanup = qScopeGuard([] {
            if (reader) CloseHandle(reader);
            if (signalWriter) CloseHandle(signalWriter);
            reader = signalWriter = nullptr;
            useReader = denyAck = false;
        });
        QString token;
        {
            portable::TunnelConfig transfer;
            QVERIFY(transfer.commandLine(exe, {}).isEmpty());
            QVERIFY(transfer.commandLine(exe, config + QChar::Null).isEmpty());
            const auto command = transfer.commandLine(exe, config);
            QVERIFY(systemReadOnly);
            token = command.section(' ', -1);
            QVERIFY(!QUuid(token).isNull());
            QCOMPARE(command, QStringLiteral("\"C:/Test Folder/helper.exe\" tunneldaemon ") + token);
            QVERIFY(portable::TunnelConfig::receive(config).isEmpty());
            QVERIFY(portable::TunnelConfig::receive(token).isEmpty());
            const QString object = QStringLiteral("Local\\AmneziaPortable-AWG-") + token;
            const auto local = object.toStdWString();
            HANDLE denied = OpenFileMappingW(FILE_MAP_READ, FALSE, local.c_str());
            const DWORD error = GetLastError();
            if (denied)
                CloseHandle(denied);
            QVERIFY(!denied);
            QCOMPARE(error, DWORD(ERROR_ACCESS_DENIED));
            useReader = true;
            denyAck = true;
            QVERIFY(portable::TunnelConfig::receive(token).isEmpty());
            QVERIFY(!transfer.received());
            denyAck = false;
            QCOMPARE(portable::TunnelConfig::receive(token), config);
            QVERIFY(transfer.received());
        }
        QVERIFY(portable::TunnelConfig::receive(token).isEmpty());
    }
    void awgServiceStatus()
    {
        QString stage;
        DWORD code = 0, detail = 0;
        auto reset = qScopeGuard([] { portable::startupSink = {}; });
        portable::startupSink = [&](const char *value, DWORD error, DWORD extra) {
            stage = QString::fromLatin1(value);
            code = error;
            detail = extra;
        };
        serviceState = 0;
        QVERIFY(!portable::waitForTunnel(nullptr, SERVICE_RUNNING, 0));
        QCOMPARE(stage, QStringLiteral("query-failed"));
        QCOMPARE(code, DWORD(ERROR_INVALID_HANDLE));
        serviceState = SERVICE_STOPPED;
        QVERIFY(!portable::waitForTunnel(nullptr, SERVICE_RUNNING, 1000));
        QCOMPARE(stage, QStringLiteral("early-stop"));
        QCOMPARE(code, DWORD(ERROR_SERVICE_SPECIFIC_ERROR));
        QCOMPARE(detail, DWORD(3));
        QVERIFY(portable::waitForTunnel(nullptr, SERVICE_STOPPED, 0));
        serviceState = SERVICE_START_PENDING;
        QVERIFY(!portable::waitForTunnel(nullptr, SERVICE_RUNNING, 10));
        QCOMPARE(stage, QStringLiteral("timeout"));
        QCOMPARE(code, DWORD(ERROR_TIMEOUT));
        serviceState = SERVICE_RUNNING;
        QVERIFY(portable::waitForTunnel(nullptr, SERVICE_RUNNING, 0));
    }
    void awgPipe()
    {
        const auto name = (QStringLiteral("\\\\.\\pipe\\AmneziaPortableTest-") +
                           QUuid::createUuid().toString(QUuid::WithoutBraces)).toStdWString();
        QString stage;
        auto reset = qScopeGuard([] { portable::startupSink = {}; });
        portable::startupSink = [&](const char *value, DWORD, DWORD) { stage = QString::fromLatin1(value); };
        QVERIFY(portable::tunnelRequest(name.c_str(), "get=1", 100).isEmpty());
        QCOMPARE(stage, QStringLiteral("pipe-open"));
        HANDLE server = CreateNamedPipeW(name.c_str(), PIPE_ACCESS_DUPLEX, PIPE_REJECT_REMOTE_CLIENTS,
                                         1, 4096, 4096, 0, nullptr);
        QVERIFY(server != INVALID_HANDLE_VALUE);
        auto close = qScopeGuard([&] { CloseHandle(server); });
        QElapsedTimer elapsed;
        elapsed.start();
        QVERIFY(portable::tunnelRequest(name.c_str(), "get=1", 50).isEmpty());
        QCOMPARE(stage, QStringLiteral("pipe-timeout"));
        QVERIFY(elapsed.elapsed() < 2000);
        QVERIFY(DisconnectNamedPipe(server));
        CloseHandle(server);
        server = CreateNamedPipeW(name.c_str(), PIPE_ACCESS_DUPLEX, PIPE_REJECT_REMOTE_CLIENTS,
                                  1, 4096, 4096, 0, nullptr);
        QVERIFY(server != INVALID_HANDLE_VALUE);
        auto responder = std::async(std::launch::async, [server] {
            if (!ConnectNamedPipe(server, nullptr) && GetLastError() != ERROR_PIPE_CONNECTED)
                return false;
            char request[32];
            DWORD size = 0;
            if (!ReadFile(server, request, sizeof(request), &size, nullptr)
                || QByteArray(request, size) != "get=1\n\n")
                return false;
            return WriteFile(server, "errno=0\n\n", 9, &size, nullptr) != FALSE;
        });
        auto reply = portable::tunnelRequest(name.c_str(), "get=1", 2000);
        if (reply.isEmpty())
            qWarning() << "Test pipe failure" << stage;
        QCOMPARE(reply, QStringLiteral("errno=0"));
        QVERIFY(responder.get());
    }
    void appSplitPolicy()
    {
        struct Driver {
            int &stops;
            bool startOk = true, excludeOk = true, running = true;
            bool start(int internet, int vpn) { return startOk && internet == 2 && vpn == 3; }
            bool excludeApps(const QStringList &apps) { return excludeOk && apps == QStringList{"test.exe"}; }
            bool isRunning() { return running; }
            void stop() { ++stops; }
        };
        int creates = 0, stops = 0;
        std::unique_ptr<Driver> driver;
        auto create = [&] {
            ++creates;
            return std::make_unique<Driver>(Driver{stops});
        };
        const QStringList apps{"test.exe"};
        QCOMPARE(configureAppSplit(driver, {}, 2, 3, create), DaemonError::ERROR_NONE);
        QCOMPARE(creates, 0);
        QCOMPARE(configureAppSplit(driver, apps, 2, 3, [] { return nullptr; }), DaemonError::ERROR_SPLIT_TUNNEL_INIT_FAILURE);
        QCOMPARE(configureAppSplit(driver, apps, 2, 3, create), DaemonError::ERROR_NONE);
        QCOMPARE(configureAppSplit(driver, apps, 2, 3, create), DaemonError::ERROR_NONE);
        QCOMPARE(creates, 1);
        driver->excludeOk = false;
        QCOMPARE(configureAppSplit(driver, apps, 2, 3, create), DaemonError::ERROR_SPLIT_TUNNEL_EXCLUDE_FAILURE);
        QVERIFY(!driver);
        QCOMPARE(configureAppSplit(driver, apps, 0, 3, create), DaemonError::ERROR_SPLIT_TUNNEL_START_FAILURE);
        QVERIFY(!driver);
        driver = create();
        driver->running = false;
        QCOMPARE(configureAppSplit(driver, apps, 2, 3, create), DaemonError::ERROR_SPLIT_TUNNEL_START_FAILURE);
        QVERIFY(!driver);
        QCOMPARE(configureAppSplit(driver, apps, 2, 3, create), DaemonError::ERROR_NONE);
        QCOMPARE(configureAppSplit(driver, {}, 0, 0, create), DaemonError::ERROR_NONE);
        QCOMPARE(stops, 4);
        QVERIFY(!driver);
    }
    void lateCallback() { late = true; QVERIFY(run()); QVERIFY(!callback); }
};
int main(int argc, char **argv)
{
    if (argc > 1 && !strcmp(argv[1], "-device")) {
        const auto pid = GetCurrentProcessId();
        DWORD written = 0;
        WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), &pid, sizeof(pid), &written, nullptr);
        Sleep(10000);
        return 0;
    }
    QCoreApplication app(argc, argv);
    WinTunReadyTest test;
    return QTest::qExec(&test, argc, argv);
}
#include "testWinTunReady.moc"
