#pragma once

#include <QDeadlineTimer>
#include <QHash>
#include <QHostAddress>
#include <QHostInfo>
#include <QQueue>
#include <QThreadPool>
#include <atomic>
#include <functional>
#include <memory>

class ServerLatency final : public QObject
{
    Q_OBJECT
public:
    using Probe = std::function<int(const QHostAddress &, const std::atomic_bool &)>;
    enum { Unavailable = -3, Measuring = -2, NoReply = -1 };
    using Lookup = std::function<int(const QString &, QObject *, std::function<void(const QHostInfo &)>)>;
    explicit ServerLatency(Probe probe = {}, Lookup lookup = {}, int timeout = 2000);
    ~ServerLatency() override;
    void start(const QStringList &hosts, bool connected, bool force);
    void cancel();
    void invalidate();
    int value(const QString &host) const;
    static int median(QList<int> replies);

signals:
    void changed(const QString &host);
    void networkChanged();

private:
    void pump();
    void finish(const QString &host, int result);
    void measure(const QString &host, const QHostAddress &address);
    struct Entry {
        int result;
        QDeadlineTimer expiry;
    };
    QHash<QString, Entry> m_cache[2];
    QHash<QString, int> m_values;
    QHash<QString, int> m_lookups;
    QQueue<QString> m_pending;
    std::shared_ptr<std::atomic_bool> m_cancel;
    QThreadPool m_pool;
    Probe m_probe;
    Lookup m_lookup;
    int m_dnsTimeout;
    void *m_routeHandle = nullptr;
    int m_active = 0;
    bool m_connected = false;
};
