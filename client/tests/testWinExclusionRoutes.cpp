#include "windowsroutemonitor.h"
#include <QtTest>
#include "portableDnsPolicy.h"
#include <fwpmu.h>
#pragma comment(lib, "Fwpuclnt")
namespace {
int dnsOpened, dnsClosed, dnsAborted, dnsCommitted, dnsFail;
QSet<int> dnsRules;
DWORD fakeDnsOpen(FWPM_SESSION0* session, HANDLE* handle) {
    if (session->flags != FWPM_SESSION_FLAG_DYNAMIC) return ERROR_INVALID_PARAMETER;
    ++dnsOpened;
    *handle = reinterpret_cast<HANDLE>(1);
    return ERROR_SUCCESS;
}
DWORD fakeDnsFilter(const FWPM_FILTER0* filter) {
    const auto* c = filter->filterCondition;
    if (filter->action.type != FWP_ACTION_BLOCK || filter->numFilterConditions != 3 ||
        c[0].fieldKey != FWPM_CONDITION_IP_PROTOCOL || c[0].matchType != FWP_MATCH_EQUAL ||
        c[1].fieldKey != FWPM_CONDITION_IP_REMOTE_PORT || c[1].conditionValue.uint16 != 53 ||
        c[1].matchType != FWP_MATCH_EQUAL || c[2].fieldKey != FWPM_CONDITION_IP_LOCAL_INTERFACE ||
        c[2].matchType != FWP_MATCH_NOT_EQUAL || *c[2].conditionValue.uint64 != 99)
        return ERROR_INVALID_PARAMETER;
    const auto family = filter->layerKey == FWPM_LAYER_OUTBOUND_TRANSPORT_V4 ? 400 :
                        filter->layerKey == FWPM_LAYER_OUTBOUND_TRANSPORT_V6 ? 600 : 0;
    dnsRules.insert(family + c[0].conditionValue.uint8);
    return dnsRules.size() == dnsFail ? ERROR_ACCESS_DENIED : ERROR_SUCCESS;
}
}
#define FwpmEngineOpen0(a,b,c,s,h) fakeDnsOpen(s,h)
#define FwpmEngineClose0(h) (++dnsClosed)
#define FwpmTransactionBegin0(h,f) ERROR_SUCCESS
#define FwpmTransactionAbort0(h) (++dnsAborted)
#define FwpmTransactionCommit0(h) (++dnsCommitted, ERROR_SUCCESS)
#define FwpmSubLayerAdd0(h,s,d) ERROR_SUCCESS
#define FwpmFilterAdd0(h,f,s,i) fakeDnsFilter(f)
#include "portableDnsGuard.h"
#undef FwpmEngineOpen0
#undef FwpmEngineClose0
#undef FwpmTransactionBegin0
#undef FwpmTransactionAbort0
#undef FwpmTransactionCommit0
#undef FwpmSubLayerAdd0
#undef FwpmFilterAdd0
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
    QList<MIB_IPFORWARD_ROW2> rows = existing + installed;
    for (auto family : {AF_INET, AF_INET6}) {
        MIB_IPFORWARD_ROW2 row{};
        row.DestinationPrefix.Prefix.si_family = row.NextHop.si_family = family;
        row.InterfaceLuid.Value = gateway;
        row.InterfaceIndex = ULONG(gateway);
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
    void managedDelta()
    {
        WindowsRouteMonitor monitor(99, nullptr);
        const IPAddress left(QStringLiteral("192.0.2.0/25")), right(QStringLiteral("192.0.2.128/25"));
        const IPAddress host(QStringLiteral("192.0.2.9")), extra(QStringLiteral("198.51.100.1"));
        QVERIFY(monitor.setSiteRoutes({left, right, host}));
        QCOMPARE(installed.size(), 1);
        QCOMPARE(int(installed.first().DestinationPrefix.PrefixLength), 24);
        QVERIFY(monitor.setSiteRoutes({host, right, left, extra}));
        QCOMPARE(writes, 2);
        QCOMPARE(deletes, 0);
        QVERIFY(monitor.setSiteRoutes({left, right}));
        QCOMPARE(deletes, 1);
        QCOMPARE(snapshots, 3);
        auto competing = installed.first();
        competing.InterfaceLuid.Value = 3;
        competing.Metric = 5;
        existing.append(competing);
        monitor.routeChanged();
        QCOMPARE(installed.size(), 2);
        for (const auto &row : installed) {
            QCOMPARE(int(row.DestinationPrefix.PrefixLength), 25);
            QCOMPARE(row.InterfaceLuid.Value, quint64(3));
        }
        existing.clear();
        monitor.routeChanged();
        QCOMPARE(installed.size(), 1);
        QCOMPARE(int(installed.first().DestinationPrefix.PrefixLength), 24);
        installed.clear();
        monitor.routeChanged();
        QCOMPARE(installed.size(), 1);
        deleteFailAt = deletes + 1;
        QVERIFY(!monitor.setSiteRoutes({extra}));
        QCOMPARE(installed.size(), 1);
        QCOMPARE(int(installed.first().DestinationPrefix.PrefixLength), 24);
        failAt = writes + 1;
        QVERIFY(!monitor.setSiteRoutes({extra}));
        QCOMPARE(installed.size(), 1);
        QVERIFY(monitor.setSiteRoutes({}));
        QVERIFY(installed.isEmpty());
    }

    void dnsGuardLifetime()
    {
        dnsOpened = dnsClosed = dnsAborted = dnsCommitted = 0;
        dnsRules.clear();
        dnsFail = 3;
        {
            PortableDnsGuard guard;
            QCOMPARE(guard.start(99), DWORD(ERROR_ACCESS_DENIED));
            QCOMPARE(dnsClosed, 1);
            QCOMPARE(dnsAborted, 1);
            QCOMPARE(dnsCommitted, 0);
            dnsRules.clear();
            dnsFail = 0;
            QCOMPARE(guard.start(99), DWORD(ERROR_SUCCESS));
            QCOMPARE(dnsRules, QSet<int>({406,417,606,617}));
            QCOMPARE(dnsCommitted, 1);
            guard.reset();
            QCOMPARE(dnsClosed, 2);
            QCOMPARE(guard.start(99), DWORD(ERROR_SUCCESS));
        }
        QCOMPARE(dnsClosed, dnsOpened);
    }

    void dnsProbeResponses()
    {
        QVERIFY(PortableDns::managedPair("100.64.0.1","8.8.4.4"));
        QVERIFY(!PortableDns::managedPair("10.0.0.1","8.8.4.4"));
        const auto q = PortableDns::question(true, 1234);
        auto reply = q;
        reply[2] = char(0x81);
        reply[3] = char(0x82);
        QCOMPARE(PortableDns::response(q, reply), 2);
        QCOMPARE(PortableDns::response(q, q), -1);
        QCOMPARE(PortableDns::response(q, reply.left(8)), -1);
        QCOMPARE(PortableDns::response(PortableDns::question(false, 1234), reply), -1);
        QCOMPARE(PortableDns::response(PortableDns::question(true, 5678), reply), -1);
        reply[3] = char(0x80);
        reply[7] = 1;
        reply.append(QByteArray::fromHex("c00c000100010000000a00047f000001"));
        QCOMPARE(PortableDns::response(q, reply), 0);
        reply[2] = char(0x83);
        QCOMPARE(PortableDns::response(q, reply), -1);
    }

    void dnsProbeExchange()
    {
        QUdpSocket server;
        QVERIFY(server.bind(QHostAddress(QHostAddress::LocalHost), 0));
        qInfo() << "DNS test loopback port" << server.localPort();
        bool validate = true;
        connect(&server, &QUdpSocket::readyRead, &server, [&] {
            while (server.hasPendingDatagrams()) {
                QHostAddress from;
                quint16 port = 0;
                QByteArray packet(server.pendingDatagramSize(), Qt::Uninitialized);
                QVERIFY(server.readDatagram(packet.data(), packet.size(), &from, &port) > 0);
                packet[2] = char(0x81);
                if (validate && packet.contains("dnssec-failed")) {
                    packet[3] = char(0x82);
                } else {
                    packet[3] = char(0x80);
                    packet[7] = 1;
                    packet.append(QByteArray::fromHex("c00c000100010000000a00047f000001"));
                }
                server.writeDatagram(packet, from, port);
            }
        });
        for (const bool expected : {true, false}) {
            validate = expected;
            int calls = 0;
            QObject owner;
            new PortableDns::Probe(&owner, QHostAddress::LocalHost, [&](bool result) {
                QCOMPARE(result, expected);
                ++calls;
            }, server.localPort());
            QTRY_COMPARE_WITH_TIMEOUT(calls, 1, 1000);
        }
        // Leave the last requests unanswered while tearing down the connection.
        server.disconnect(&server);
        bool stale = false;
        {
            QObject owner;
            new PortableDns::Probe(&owner, QHostAddress::LocalHost,
                                    [&](bool) { stale = true; }, server.localPort());
        }
        QTest::qWait(50);
        QVERIFY(!stale);
    }

    void dnsPriority()
    {
        WindowsRouteMonitor monitor(99, nullptr);
        QSet<IPAddress> direct;
        monitor.setInternalRouter(IPAddress(QStringLiteral("198.51.100.13")),
          [&](ULONG, const QSet<IPAddress>& sites) { direct = sites; return true; });
        const IPAddress resolver(QStringLiteral("100.64.0.1"));
        const IPAddress backup(QStringLiteral("8.8.4.4"));
        monitor.protectResolvers({resolver, backup});
        const IPAddress block(QStringLiteral("100.64.0.0/10"));
        QVERIFY(monitor.setSiteRoutes({block, resolver, backup}));
        QVERIFY(installed.isEmpty());
        quint64 count = 0;
        for (const auto &net : direct) {
            QVERIFY(!net.contains(resolver.address()));
            QVERIFY(!net.contains(backup.address()));
            QVERIFY(net.subnetOf(block));
            count += quint64(1) << (32-net.prefixLength());
        }
        QCOMPARE(count, (quint64(1)<<22)-1);
        gateway = 2;
        monitor.routeChanged();
        QCOMPARE(direct.size(), 22);
        QVERIFY(monitor.setSiteRoutes({backup}));
        QVERIFY(direct.isEmpty());
        monitor.protectResolvers({});
        QVERIFY(monitor.setSiteRoutes({block, backup}));
        QVERIFY(direct.contains(block) && direct.contains(backup));
    }

    void internalRouting()
    {
        WindowsRouteMonitor monitor(99, nullptr);
        int sends = 0;
        bool accept = true;
        QSet<IPAddress> direct;
        ULONG output = 0;
        const IPAddress peer(QStringLiteral("198.51.100.17"));
        const IPAddress remote(QStringLiteral("192.0.2.0/24"));
        const IPAddress local(QStringLiteral("10.0.0.0/8"));
        MIB_IPFORWARD_ROW2 route{};
        route.DestinationPrefix.Prefix.si_family = route.NextHop.si_family = AF_INET;
        route.DestinationPrefix.PrefixLength = 24;
        route.InterfaceLuid.Value = 3;
        inet_pton(AF_INET, "10.0.1.0", &route.DestinationPrefix.Prefix.Ipv4.sin_addr);
        existing.append(route);
        monitor.setInternalRouter(peer, [&](ULONG index, const QSet<IPAddress> &sites) {
            if (!accept) return false;
            ++sends;
            direct = sites;
            output = index;
            return true;
        });
        QVERIFY(monitor.setSiteRoutes({remote, local, peer}));
        QCOMPARE(output, 1UL);
        QCOMPARE(direct.size(), 1);
        QVERIFY(direct.contains(remote));
        QCOMPARE(installed.size(), 2);
        monitor.routeChanged();
        QCOMPARE(sends, 1);
        gateway = 2;
        monitor.routeChanged();
        QCOMPARE(output, 2UL);
        QCOMPARE(sends, 2);
        accept = false;
        QVERIFY(!monitor.setSiteRoutes({local, peer}));
        QVERIFY(direct.contains(remote));
        accept = true;
        QVERIFY(monitor.setSiteRoutes({}));
        QVERIFY(installed.isEmpty());
        QVERIFY(direct.isEmpty());
    }

    void largeSiteSet()
    {
        QList<IPAddress> sites;
        const auto folder = qEnvironmentVariable("AMNEZIA_TEST_SITE_FOLDER");
        if (folder.isEmpty()) {
            for (int i = 0; i < 14035; ++i) {
                sites.append(IPAddress(QHostAddress(0x64000000u + i * 256), 25));
                sites.append(IPAddress(QHostAddress(0x64000001u + i * 256)));
            }
        } else {
            for (const auto &name : {"amnezia.json", "amnezia_my.json"}) {
                QFile input(QDir(folder).filePath(name));
                QVERIFY(input.open(QIODevice::ReadOnly));
                const auto rows = QJsonDocument::fromJson(input.readAll()).array();
                QVERIFY(!rows.isEmpty());
                for (const auto &row : rows) {
                    const auto host = row.toObject()["hostname"].toString();
                    managedRoutes::Range range;
                    if (managedRoutes::parse(host, range)) {
                        sites.append(IPAddress(host));
                    } else {
                        auto addresses = row.toObject()["ips"].toArray();
                        addresses.append(row.toObject()["ip"]);
                        for (const auto &ip : addresses)
                            if (!ip.toString().isEmpty()) sites.append(IPAddress(ip.toString()));
                    }
                }
            }
        }
        auto coverage = [](const QList<IPAddress> &list) {
            QList<managedRoutes::Range> ranges, merged;
            for (const auto &site : list) {
                const auto &ip = site.address();
                if (!ip.isMulticast() && !ip.isLoopback() && !ip.isBroadcast() && !ip.isLinkLocal())
                    ranges.append({ip.toIPv4Address(), site.broadcastAddress().toIPv4Address()});
            }
            std::sort(ranges.begin(), ranges.end());
            for (const auto &range : std::as_const(ranges)) {
                if (merged.isEmpty() || quint64(merged.last().second) + 1 < range.first)
                    merged.append(range);
                else
                    merged.last().second = qMax(merged.last().second, range.second);
            }
            return merged;
        };
        WindowsRouteMonitor monitor(99, nullptr);
        QVERIFY(monitor.setSiteRoutes(sites));
        QList<IPAddress> result;
        for (const auto &row : std::as_const(installed)) {
            const auto &p = row.DestinationPrefix;
            result.append(IPAddress(QHostAddress(ntohl(p.Prefix.Ipv4.sin_addr.s_addr)), p.PrefixLength));
        }
        QVERIFY(coverage(result) == coverage(sites));
        if (folder.isEmpty()) QCOMPARE(result.size(), 14035);
        const int initial = writes;
        std::reverse(sites.begin(), sites.end());
        QVERIFY(monitor.setSiteRoutes(sites));
        monitor.routeChanged();
        QCOMPARE(writes, initial);
        QCOMPARE(deletes, 0);
        qInfo() << "Input" << QSet<IPAddress>(sites.begin(), sites.end()).size()
                << "installed" << initial << "unchanged writes" << writes - initial;
        sites.append(IPAddress(QStringLiteral("192.0.2.99")));
        QVERIFY(monitor.setSiteRoutes(sites));
        QCOMPARE(writes, initial + 1);
        QCOMPARE(deletes, 0);
        monitor.flushExclusionRoutes();
        WindowsRouteMonitor internal(99, nullptr);
        QSet<IPAddress> inMemory;
        internal.setInternalRouter(IPAddress(QStringLiteral("192.0.2.99")), [&](ULONG, const QSet<IPAddress> &rules) {
            inMemory = rules;
            return true;
        });
        QVERIFY(internal.setSiteRoutes(sites));
        QCOMPARE(installed.size(), 1);
        QCOMPARE(inMemory.size(), initial);
        QVERIFY(coverage(inMemory.values()) == coverage(result));
        qInfo() << "Internal" << inMemory.size() << "native" << installed.size();
        const QList<IPAddress> dns{IPAddress(QStringLiteral("100.64.0.1")),
                                   IPAddress(QStringLiteral("8.8.4.4")),
                                   IPAddress(QStringLiteral("8.8.8.8"))};
        internal.protectResolvers(dns);
        QVERIFY(internal.setSiteRoutes(sites));
        QCOMPARE(installed.size(), 1);
        auto remaining = coverage(result);
        for (const auto &resolver : dns) {
            const auto addr = resolver.address().toIPv4Address();
            QList<managedRoutes::Range> next;
            for (const auto &range : std::as_const(remaining)) {
                if (addr < range.first || addr > range.second) next.append(range);
                else {
                    if (addr > range.first) next.append({range.first, addr-1});
                    if (addr < range.second) next.append({addr+1, range.second});
                }
            }
            remaining = next;
        }
        QVERIFY(coverage(inMemory.values()) == remaining);
        qInfo() << "DNS protected" << inMemory.size() << "native" << installed.size();

        // Diagnostic B uses the stock tunnel. The same DNS exceptions must
        // survive when Windows handles the full list instead of the router.
        internal.flushExclusionRoutes();
        QVERIFY(installed.isEmpty());
        WindowsRouteMonitor stock(99, nullptr);
        stock.protectResolvers(dns);
        sites.removeLast(); // synthetic peer added above
        QVERIFY(stock.setSiteRoutes(sites));
        QList<IPAddress> nativeRules;
        for (const auto &row : std::as_const(installed)) {
            const auto &p = row.DestinationPrefix;
            nativeRules.append(IPAddress(QHostAddress(ntohl(p.Prefix.Ipv4.sin_addr.s_addr)), p.PrefixLength));
        }
        QVERIFY(coverage(nativeRules) == remaining);
        qInfo() << "Stock DNS protected" << nativeRules.size();
    }

    void coalesceChanges()
    {
        WindowsRouteMonitor monitor(99, nullptr);
        for (int i = 0; i < 5; ++i) {
            monitor.scheduleRefresh();
            QTest::qWait(10);
        }
        QTRY_COMPARE_WITH_TIMEOUT(snapshots, 1, 1000);
        QTest::qWait(200);
        QCOMPARE(snapshots, 1);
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
