#include <QtTest>
#include "serverLatency.h"

class ServerLatencyTest : public QObject
{
    Q_OBJECT
private slots:
    void samples()
    {
        QCOMPARE(ServerLatency::median({}), -1);
        QCOMPARE(ServerLatency::median({44}), 44);
        QCOMPARE(ServerLatency::median({41, 43}), 42);
        QCOMPARE(ServerLatency::median({45, 9, 42}), 42);
    }
    void deduplicateAndCache()
    {
        std::atomic_int calls = 0;
        ServerLatency latency([&](const QHostAddress &, const auto &) { ++calls; return 42; });
        const QString host = QStringLiteral("192.0.2.1");
        latency.start({host, host, {}}, false, false);
        QTRY_COMPARE(latency.value(host), 42);
        QCOMPARE(calls.load(), 1);
        QCOMPARE(latency.value({}), ServerLatency::Unavailable);
        latency.start({host}, false, false);
        QCOMPARE(latency.value(host), 42);
        QCOMPARE(calls.load(), 1);
        latency.start({host}, false, true);
        QTRY_COMPARE(calls.load(), 2);
        latency.start({host}, true, false);
        QTRY_COMPARE(calls.load(), 3);
        latency.invalidate();
        latency.start({host}, true, false);
        QTRY_COMPARE(calls.load(), 4);
    }
    void networkTransition()
    {
        std::atomic_int calls = 0;
        ServerLatency latency([&](const QHostAddress &, const auto &) { return ++calls; });
        const QString host = QStringLiteral("192.0.2.1");
        latency.start({host}, true, false);
        QTRY_COMPARE(latency.value(host), 1);
        latency.start({host}, false, false);
        QTRY_COMPARE(latency.value(host), 2);
        latency.start({host}, true, false);
        QTRY_COMPARE_WITH_TIMEOUT(latency.value(host), 3, 300);
    }
    void replaceAndCancel()
    {
        ServerLatency latency([](const QHostAddress &host, const auto &) {
            QThread::msleep(20);
            return host.protocol() == QAbstractSocket::IPv6Protocol ? 29 : 40;
        });
        latency.start({"192.0.2.1"}, false, false);
        latency.start({"2001:db8::1"}, false, true);
        QTRY_COMPARE(latency.value("2001:db8::1"), 29);
        QCOMPARE(latency.value("192.0.2.1"), ServerLatency::Unavailable);
        latency.start({"192.0.2.2"}, false, true);
        latency.cancel();
        QTest::qWait(60);
        QCOMPARE(latency.value("192.0.2.2"), ServerLatency::Unavailable);
    }
    void limitAndResponsive()
    {
        std::atomic_int active = 0, peak = 0, calls = 0;
        ServerLatency latency([&](const QHostAddress &, const auto &) {
            int n = ++active;
            peak.store(qMax(peak.load(), n));
            QThread::msleep(8);
            --active;
            ++calls;
            return -1;
        });
        QStringList hosts;
        for (int i = 1; i <= 128; ++i) hosts << QHostAddress(0xc0000200u + i).toString();
        bool responsive = false;
        QTimer::singleShot(0, &latency, [&] { responsive = true; });
        latency.start(hosts, false, false);
        QTRY_VERIFY(responsive);
        QVERIFY(calls < 128);
        QTRY_COMPARE(calls.load(), 128);
        QTRY_COMPARE(latency.value(hosts.last()), -1);
        QVERIFY(peak <= 4);
    }
    void dnsFailure()
    {
        int requests = 0;
        ServerLatency latency([](const QHostAddress &, const auto &) { return 42; },
                              [&](const QString &host, QObject *owner, auto completed) {
                                  ++requests;
                                  if (host.startsWith("failure")) {
                                      QTimer::singleShot(0, owner, [completed] {
                                          QHostInfo info;
                                          info.setError(QHostInfo::HostNotFound);
                                          completed(info);
                                      });
                                  }
                                  return -1;
                              }, 25);
        latency.start({"failure.invalid", "timeout.invalid"}, false, false);
        QCOMPARE(requests, 2);
        QTRY_COMPARE(latency.value("failure.invalid"), ServerLatency::Unavailable);
        QTRY_COMPARE(latency.value("timeout.invalid"), ServerLatency::Unavailable);
    }
};
QTEST_GUILESS_MAIN(ServerLatencyTest)
#include "testServerLatency.moc"
