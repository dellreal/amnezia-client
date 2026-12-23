#pragma once

#include <QHostAddress>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QSet>

namespace managedRoutes
{
    using Range = QPair<quint32, quint32>;

    inline bool parse(const QString &text, Range &range)
    {
        const auto subnet = QHostAddress::parseSubnet(text);
        const int bits = subnet.second;
        if (bits < 4 || bits > 32 || subnet.first.protocol() != QAbstractSocket::IPv4Protocol)
            return false;
        const auto start = subnet.first.toIPv4Address();
        if (!start || (bits < 8 && !(bits == 4 && start == 0xe0000000u)))
            return false;
        QString canonical = subnet.first.toString();
        if (bits != 32 || text.contains('/'))
            canonical += "/" + QString::number(bits);
        if (text != canonical)
            return false;
        range = { start, start | ((quint32(1) << (32 - bits)) - 1) };
        return true;
    }

    struct Statistics
    {
        int count = 0;
        int added = -1;
        int removed = -1;
    };

    inline Statistics statistics(const QByteArray &previous, const QByteArray &updated)
    {
        const auto rows = QJsonDocument::fromJson(updated).array();
        Statistics stats { int(rows.size()) };
        if (previous.isEmpty())
            return stats;
        if (previous == updated)
            return { stats.count, 0, 0 };
        const auto before = QJsonDocument::fromJson(previous).array();
        if (before.isEmpty() || before.size() > 50000)
            return stats;
        QSet<QString> remaining;
        for (const auto &entry : before) {
            const auto host = entry.toObject()["hostname"].toString();
            Range range;
            if (!parse(host, range))
                return stats;
            remaining.insert(host);
        }
        stats.added = 0;
        for (const auto &entry : rows)
            if (!remaining.remove(entry.toObject()["hostname"].toString()))
                ++stats.added;
        stats.removed = remaining.size();
        return stats;
    }
}
