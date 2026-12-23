#include "windowsroutemonitor.h"
#include <QtTest>
#include "../platforms/windows/managedRoutes.h"
#include <QLocalServer>
#include "activationCancellation.h"

namespace {
int snapshots, metrics, writes, deletes, failAt, deleteFailAt;
quint64 gateway;
QList<MIB_IPFORWARD_ROW2> installed;
QList<MIB_IPFORWARD_ROW2> existing;

template<typename Table, typename Row>
void copyTable(Table **out, const QList<Row> &rows)
{
    *out = static_cast<Table *>(calloc(1, sizeof(Table) + rows.size() * sizeof(Row)));
    (*out)->NumEntries = rows.size();
    std::copy(rows.begin(), rows.end(), (*out)->Table);
}
DWORD routes(ADDRESS_FAMILY, PMIB_IPFORWARD_TABLE2 *out)
{
    ++snapshots;
    QList<MIB_IPFORWARD_ROW2> rows = existing;
    for (auto family : {AF_INET, AF_INET6}) {
        MIB_IPFORWARD_ROW2 row{};
        row.DestinationPrefix.Prefix.si_family = row.NextHop.si_family = family;
        row.InterfaceLuid.Value = gateway;
        rows.append(row);
    }
    copyTable(out, rows);
    return NO_ERROR;
}
DWORD interfaces(ADDRESS_FAMILY, PMIB_IPINTERFACE_TABLE *out)
{
    ++metrics;
    QList<MIB_IPINTERFACE_ROW> rows;
    for (auto family : {AF_INET, AF_INET6}) {
        for (quint64 luid : {gateway, quint64(3)}) {
            MIB_IPINTERFACE_ROW row{};
            row.InterfaceLuid.Value = luid;
            row.Connected = true;
            row.Family = family;
            rows.append(row);
        }
    }
    copyTable(out, rows);
    return NO_ERROR;
}
DWORD createRoute(const MIB_IPFORWARD_ROW2 *row)
{
    if (++writes == failAt) return ERROR_ACCESS_DENIED;
    installed.append(*row);
    return NO_ERROR;
}
DWORD removeRoute(const MIB_IPFORWARD_ROW2 *row)
{
    if (++deletes == deleteFailAt) return ERROR_ACCESS_DENIED;
    for (int i = 0; i < installed.size(); ++i) {
        if (row->InterfaceLuid.Value == installed[i].InterfaceLuid.Value &&
            !memcmp(&row->DestinationPrefix, &installed[i].DestinationPrefix, sizeof(IP_ADDRESS_PREFIX))) {
            installed.removeAt(i);
            return NO_ERROR;
        }
    }
    return ERROR_NOT_FOUND;
}
}
#define GetIpForwardTable2 routes
#define GetIpInterfaceTable interfaces
#define CreateIpForwardEntry2 createRoute
#define DeleteIpForwardEntry2 removeRoute
#define FreeMibTable free
#define NotifyRouteChange2(...) NO_ERROR
#define CancelMibChangeNotify2(...) NO_ERROR
#include "windowsroutemonitor.cpp"

class WinExclusionRoutesTest : public QObject
{
    Q_OBJECT
    bool batch(WindowsRouteMonitor &monitor, const QList<IPAddress> &addresses)
    {
        return monitor.addExclusionRoutes(addresses);
    }
private slots:
    void init()
    {
        snapshots = metrics = writes = deletes = failAt = deleteFailAt = 0;
        installed.clear();
        existing.clear();
        gateway = 1;
    }
    void managedExclusions()
    {
        managedRoutes::Range range;
        QVERIFY(managedRoutes::parse("192.0.2.0/24", range));
        QCOMPARE(range.second - range.first, 255u);
        for (const auto &invalid : { "0.0.0.0/0", "invalid", "192.0.2.7/24", "::1", "192.0.2.0/33" })
            QVERIFY(!managedRoutes::parse(invalid, range));
    }

    void routeStatistics()
    {
        const QByteArray initial = R"([{"hostname":"192.0.2.1"},{"hostname":"192.0.2.2"}])";
        const QByteArray swapped = R"([{"hostname":"192.0.2.2"},{"hostname":"192.0.2.3"}])";
        const auto first = managedRoutes::statistics({ }, initial);
        QCOMPARE(first.count, 2);
        QCOMPARE(first.added, -1);
        QCOMPARE(first.removed, -1);
        const auto same = managedRoutes::statistics(initial, initial);
        QCOMPARE(same.added, 0);
        QCOMPARE(same.removed, 0);
        const auto changed = managedRoutes::statistics(initial, swapped);
        QCOMPARE(changed.count, 2);
        QCOMPARE(changed.added, 1);
        QCOMPARE(changed.removed, 1);
        const auto reduced = managedRoutes::statistics(swapped, R"([{"hostname":"192.0.2.3"}])");
        QCOMPARE(reduced.added, 0);
        QCOMPARE(reduced.removed, 1);
        QCOMPARE(managedRoutes::statistics("invalid", initial).added, -1);
    }

    void mixed()
    {
        WindowsRouteMonitor monitor(99, nullptr);
        QList<IPAddress> list;
        for (auto text : {"192.0.2.0/25", "192.0.2.127", "192.0.2.128", "2001:db8::1", "192.0.2.127"})
            list.append(IPAddress(QString::fromLatin1(text)));
        QVERIFY(batch(monitor, list));
        QCOMPARE(installed.size(), 4);
        QCOMPARE(snapshots, 1);
        QCOMPARE(metrics, 1);
        QCOMPARE(installed[0].DestinationPrefix.PrefixLength, 25);
        QCOMPARE(installed[1].DestinationPrefix.PrefixLength, 32);
        QCOMPARE(installed[2].DestinationPrefix.PrefixLength, 32);
        QCOMPARE(installed[3].DestinationPrefix.PrefixLength, 128);
        gateway = 2;
        monitor.routeChanged();
        for (auto row : installed) QCOMPARE(row.InterfaceLuid.Value, 2);
        monitor.flushExclusionRoutes();
        QVERIFY(installed.isEmpty());
    }
    void retryCleanup()
    {
        WindowsRouteMonitor monitor(99, nullptr);
        IPAddress route(QStringLiteral("192.0.2.1"));
        QVERIFY(monitor.addExclusionRoute(route));
        deleteFailAt = 1;
        QVERIFY(!monitor.deleteExclusionRoute(route));
        QVERIFY(monitor.deleteExclusionRoute(route));
        QVERIFY(installed.isEmpty());
    }
    void rollbackRetry()
    {
        WindowsRouteMonitor monitor(99, nullptr);
        failAt = 2;
        deleteFailAt = 1;
        QVERIFY(!batch(monitor, {IPAddress(QStringLiteral("192.0.2.1")), IPAddress(QStringLiteral("192.0.2.2"))}));
        monitor.flushExclusionRoutes();
        QVERIFY(installed.isEmpty());
    }
    void shared()
    {
        WindowsRouteMonitor monitor(99, nullptr);
        IPAddress route(QStringLiteral("192.0.2.1"));
        QVERIFY(monitor.addExclusionRoute(route));
        QVERIFY(monitor.addExclusionRoute(route));
        QCOMPARE(writes, 1);
        QVERIFY(monitor.deleteExclusionRoute(route));
        QCOMPARE(deletes, 0);
        QVERIFY(monitor.deleteExclusionRoute(route));
        QCOMPARE(deletes, 1);
    }
    void cancelFromPipe()
    {
        QLocalServer server;
        QVERIFY(server.listen(QUuid::createUuid().toString(QUuid::WithoutBraces)));
        QLocalSocket client;
        client.connectToServer(server.serverName());
        QVERIFY(client.waitForConnected(1000));
        QVERIFY(server.waitForNewConnection(1000));
        auto *socket = server.nextPendingConnection();
        QVERIFY(socket);
        WindowsRouteMonitor monitor(99, nullptr);
        const QByteArray command = "{\"type\":\"deactivate\"}\n";
        auto cancelled = [&] {
            if (writes == 1) {
                client.write(command);
                client.flush();
            }
            return activationCancelled(socket, {});
        };
        QList<IPAddress> addresses;
        for (int i = 1; i < 128; ++i) addresses.append(IPAddress(QHostAddress(0xc0000200u + i)));
        QVERIFY(!monitor.addExclusionRoutes(addresses, cancelled));
        QVERIFY(installed.isEmpty());
        QVERIFY(writes > 0);
        QCOMPARE(socket->readLine(), command);
    }
    void cancelled()
    {
        WindowsRouteMonitor monitor(99, nullptr);
        int polls = 0;
        QVERIFY(!monitor.addExclusionRoutes({IPAddress(QStringLiteral("192.0.2.1")), IPAddress(QStringLiteral("192.0.2.2"))},
                                            [&] { return ++polls == 2; }));
        QCOMPARE(deletes, 1);
        QVERIFY(installed.isEmpty());
    }
    void rollback()
    {
        WindowsRouteMonitor monitor(99, nullptr);
        failAt = 2;
        QVERIFY(!batch(monitor, {IPAddress(QStringLiteral("192.0.2.1")), IPAddress(QStringLiteral("192.0.2.2"))}));
        QCOMPARE(deletes, 1);
        QVERIFY(installed.isEmpty());
    }
    void preferSpecific()
    {
        WindowsRouteMonitor monitor(99, nullptr);
        MIB_IPFORWARD_ROW2 route{};
        route.DestinationPrefix.Prefix.si_family = route.NextHop.si_family = AF_INET;
        route.DestinationPrefix.PrefixLength = 24;
        route.InterfaceLuid.Value = 3;
        route.Metric = 150;
        inet_pton(AF_INET, "192.0.2.0", &route.DestinationPrefix.Prefix.Ipv4.sin_addr);
        existing.append(route);
        QVERIFY(batch(monitor, {IPAddress(QStringLiteral("192.0.2.0/24")), IPAddress(QStringLiteral("192.0.2.1"))}));
        QCOMPARE(installed.size(), 1);
        QCOMPARE(installed.first().InterfaceLuid.Value, 3);
        monitor.flushExclusionRoutes();
        QCOMPARE(deletes, 1);
    }
    void matchingUserMetric()
    {
        WindowsRouteMonitor monitor(99, nullptr);
        MIB_IPFORWARD_ROW2 route{};
        route.DestinationPrefix.Prefix.si_family = route.NextHop.si_family = AF_INET;
        route.DestinationPrefix.PrefixLength = 24;
        route.InterfaceLuid.Value = 3;
        route.Protocol = MIB_IPPROTO_NETMGMT;
        route.Metric = EXCLUSION_ROUTE_METRIC;
        inet_pton(AF_INET, "192.0.2.0", &route.DestinationPrefix.Prefix.Ipv4.sin_addr);
        existing.append(route);
        QVERIFY(batch(monitor, {IPAddress(QStringLiteral("192.0.2.0/24")), IPAddress(QStringLiteral("192.0.2.1"))}));
        QCOMPARE(installed.size(), 1);
        QCOMPARE(installed.first().InterfaceLuid.Value, 3);
        monitor.flushExclusionRoutes();
        QCOMPARE(deletes, 1);
    }
    void measure()
    {
        for (int size : {0, 10, 100, 1000, 5000}) {
            QList<IPAddress> addresses;
            for (int i = 0; i < size; ++i) addresses.append(IPAddress(QHostAddress(0xc6120000u + i)));
            QList<qint64> elapsed;
            for (int trial = 0; trial < 6; ++trial) {
                init();
                WindowsRouteMonitor monitor(99, nullptr);
                QElapsedTimer clock;
                clock.start();
                QVERIFY(batch(monitor, addresses));
                elapsed.append(clock.nsecsElapsed());
                QCOMPARE(installed.size(), size);
            }
            qInfo() << "count=" << size << "snapshots" << snapshots << "metrics" << metrics << "ns" << elapsed;
            QVERIFY(snapshots <= 1);
        }
    }
};
QTEST_GUILESS_MAIN(WinExclusionRoutesTest)
#include "testWinExclusionRoutes.moc"
