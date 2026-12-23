#pragma once

#include <QJsonDocument>
#include <QJsonObject>
#include <QLocalSocket>

inline bool activationCancelled(QLocalSocket *socket, const QByteArray &buffer)
{
    if (socket->state() != QLocalSocket::ConnectedState) return true;
    if (!socket->bytesAvailable()) socket->waitForReadyRead(0);
    const auto pending = buffer + socket->peek(socket->bytesAvailable());
    for (int start = 0; start < pending.size();) {
        const auto end = pending.indexOf('\n', start);
        if (end < 0) break;
        const auto cmd = QJsonDocument::fromJson(pending.mid(start, end - start)).object();
        if (cmd.value("type") == "deactivate") return true;
        start = end + 1;
    }
    return socket->state() != QLocalSocket::ConnectedState;
}
