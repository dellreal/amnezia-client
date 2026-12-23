#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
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
