#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <icmpapi.h>

#include "serverLatency.h"

#include <QFutureWatcher>
#include <QHostInfo>
#include <QScopeGuard>
#include <QTimer>
#include <QUrl>
#include <QtConcurrent/QtConcurrentRun>
#include <algorithm>

namespace {
int echo(const QHostAddress &address, const std::atomic_bool &cancel)
{
    const bool v6 = address.protocol() == QAbstractSocket::IPv6Protocol;
    HANDLE handle = v6 ? Icmp6CreateFile() : IcmpCreateFile();
    if (handle == INVALID_HANDLE_VALUE)
        return ServerLatency::Unavailable;
    auto close = qScopeGuard([handle] { IcmpCloseHandle(handle); });
    sockaddr_in6 source{}, destination{};
    source.sin6_family = destination.sin6_family = AF_INET6;
    if (v6) {
        const auto bytes = address.toIPv6Address();
        memcpy(&destination.sin6_addr, bytes.c, sizeof(bytes.c));
        destination.sin6_scope_id = address.scopeId().toUInt();
    }
    QList<int> replies;
    QDeadlineTimer deadline(3100);
    for (int i = 0; i < 3 && !cancel && !deadline.hasExpired(); ++i) {
        const auto timeout = static_cast<DWORD>(qMin<qint64>(1000, deadline.remainingTime()));
        char payload[8]{};
        alignas(ICMP_ECHO_REPLY) unsigned char buffer[256]{};
        if (v6) {
            const auto count = Icmp6SendEcho2(handle, nullptr, nullptr, nullptr, &source, &destination, payload,
                                             sizeof(payload), nullptr, buffer, sizeof(buffer), timeout);
            const auto *reply = reinterpret_cast<const ICMPV6_ECHO_REPLY *>(buffer);
            if (count && reply->Status == IP_SUCCESS)
                replies.append(int(reply->RoundTripTime));
        } else {
            const auto count = IcmpSendEcho(handle, htonl(address.toIPv4Address()), payload, sizeof(payload),
                                            nullptr, buffer, sizeof(buffer), timeout);
            const auto *reply = reinterpret_cast<const ICMP_ECHO_REPLY *>(buffer);
            if (count && reply->Status == IP_SUCCESS)
                replies.append(int(reply->RoundTripTime));
        }
    }
    return ServerLatency::median(replies);
}
}

ServerLatency::ServerLatency(Probe probe, Lookup lookup, int timeout)
    : m_probe(probe ? std::move(probe) : Probe(echo)), m_lookup(std::move(lookup)), m_dnsTimeout(timeout)
{
    m_pool.setMaxThreadCount(4);
    if (m_probe.target<decltype(&echo)>()) {
        auto changed = [](void *context, MIB_IPFORWARD_ROW2 *row, MIB_NOTIFICATION_TYPE) {
            if (row && row->DestinationPrefix.PrefixLength == 0) {
                auto *self = static_cast<ServerLatency *>(context);
                QMetaObject::invokeMethod(self, &ServerLatency::networkChanged, Qt::QueuedConnection);
            }
        };
        if (NotifyRouteChange2(AF_UNSPEC, changed, this, FALSE, &m_routeHandle) != NO_ERROR)
            m_routeHandle = nullptr;
    }
}

ServerLatency::~ServerLatency()
{
    if (m_routeHandle) CancelMibChangeNotify2(m_routeHandle);
    cancel();
}

int ServerLatency::median(QList<int> replies)
{
    if (replies.isEmpty()) return NoReply;
    std::sort(replies.begin(), replies.end());
    const auto mid = replies.size() / 2;
    return (replies[(replies.size() - 1) / 2] + replies[mid]) / 2;
}

int ServerLatency::value(const QString &host) const
{
    return m_values.value(host, Unavailable);
}

void ServerLatency::cancel()
{
    if (m_cancel) *m_cancel = true;
    for (int id : std::as_const(m_lookups)) if (id >= 0) QHostInfo::abortHostLookup(id);
    m_lookups.clear();
    m_pending.clear();
    m_values.clear();
    m_active = 0;
}

void ServerLatency::invalidate()
{
    cancel();
    for (auto &cache : m_cache) cache.clear();
}

void ServerLatency::start(const QStringList &hosts, bool connected, bool force)
{
    cancel();
    m_cancel = std::make_shared<std::atomic_bool>(false);
    if (m_connected != connected) m_cache[connected].clear();
    m_connected = connected;
    auto &cache = m_cache[connected];
    for (auto it = cache.begin(); it != cache.end();) {
        if (it->expiry.hasExpired()) it = cache.erase(it);
        else ++it;
    }
    for (const auto &host : hosts) {
        if (host.isEmpty() || m_values.contains(host)) continue;
        if (!force && cache.contains(host)) {
            m_values.insert(host, cache.value(host).result);
        } else {
            m_values.insert(host, Measuring);
            m_pending.enqueue(host);
        }
    }
    pump();
}

void ServerLatency::pump()
{
    while (m_active < 4 && !m_pending.isEmpty()) {
        const auto host = m_pending.dequeue();
        const QHostAddress address(host);
        if (!address.isNull()) {
            ++m_active;
            measure(host, address);
            continue;
        }
        if (QUrl::toAce(host).isEmpty() || host.contains(' ') || host.contains('/')) {
            m_values[host] = Unavailable;
            continue;
        }
        ++m_active;
        const auto cancel = m_cancel;
        const auto resolved = [this, host, cancel](const QHostInfo &info) {
            if (*cancel || !m_lookups.remove(host)) return;
            if (info.error() != QHostInfo::NoError || info.addresses().isEmpty())
                finish(host, Unavailable);
            else
                measure(host, info.addresses().first());
        };
        const int id = m_lookup ? m_lookup(host, this, resolved) : QHostInfo::lookupHost(host, this, resolved);
        m_lookups.insert(host, id);
        QTimer::singleShot(m_dnsTimeout, this, [this, host, cancel, id] {
            if (*cancel || !m_lookups.remove(host)) return;
            if (id >= 0) QHostInfo::abortHostLookup(id);
            finish(host, Unavailable);
        });
    }
}

void ServerLatency::measure(const QString &host, const QHostAddress &address)
{
    auto *watcher = new QFutureWatcher<int>(this);
    const auto cancel = m_cancel;
    connect(watcher, &QFutureWatcher<int>::finished, this, [this, watcher, host, cancel] {
        watcher->deleteLater();
        if (!*cancel) finish(host, watcher->result());
    });
    watcher->setFuture(QtConcurrent::run(&m_pool, [probe = m_probe, address, cancel]() -> int {
        if (*cancel) return Unavailable;
        return probe(address, *cancel);
    }));
}

void ServerLatency::finish(const QString &host, int result)
{
    --m_active;
    m_values[host] = result;
    m_cache[m_connected].insert(host, {result, QDeadlineTimer(60000)});
    emit changed(host);
    pump();
}
