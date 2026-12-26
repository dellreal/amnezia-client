#pragma once

#include <QHostAddress>
#include <QRandomGenerator>
#include <QTimer>
#include <QUdpSocket>
#include <QtEndian>
#include <functional>
#include <utility>

namespace PortableDns {
inline bool managedPair(const QString& primary, const QString& secondary) {
  return primary == QStringLiteral("100.64.0.1") && secondary == QStringLiteral("8.8.4.4");
}

// Probe a known valid name and a deliberately broken signed zone. This tests
// resolver behaviour, not the authenticity of individual DNS responses.
inline QByteArray question(bool broken, quint16 id) {
  QByteArray q = QByteArray::fromHex("000001000001000000000000");
  qToBigEndian(id, q.data());
  const auto name = broken ? QByteArray("dnssec-failed.org") : QByteArray("example.com");
  for (const auto& part : name.split('.')) {
    q.append(char(part.size()));
    q.append(part);
  }
  q.append(QByteArray::fromHex("0000010001"));
  return q;
}

inline int response(const QByteArray& q, const QByteArray& data) {
  if (data.size() < q.size() || !data.startsWith(q.first(2)) ||
      (quint8(data[2]) & 0xfa) != 0x80 || data.mid(4, 2) != q.mid(4, 2) ||
      data.mid(12, q.size()-12) != q.mid(12)) return -1;
  const int code = data[3] & 15;
  if (code == 0 && (data.mid(6, 2) == QByteArray(2, 0) || data.size() == q.size())) return -1;
  return code;
}

class Probe final : public QObject {
 public:
  Probe(QObject* owner, QHostAddress target, std::function<void(bool)> finish,
        quint16 port = 53)
      : QObject(owner), server(target), serverPort(port), done(std::move(finish)) {
    if (!socket.bind(QHostAddress(QHostAddress::AnyIPv4), 0)) {
      QTimer::singleShot(0, this, [this] { complete(false); });
      return;
    }
    connect(&socket, &QUdpSocket::readyRead, this, [this] {
      while (socket.hasPendingDatagrams()) {
        QHostAddress sender;
        quint16 port = 0;
        QByteArray data(socket.pendingDatagramSize(), Qt::Uninitialized);
        if (socket.readDatagram(data.data(), data.size(), &sender, &port) < 0) break;
        if (sender != server || port != serverPort) continue;
        if (response(good, data) == 0) reachable = true;
        const int result = response(bad, data);
        if (result >= 0) rejected = result;
        if (reachable && rejected >= 0) {
          complete(rejected == 2);
          return;
        }
      }
    });
    send();
    QTimer::singleShot(1500, this, [this] { send(); });
    QTimer::singleShot(3500, this, [this] { complete(false); });
  }

 private:
  void send() {
    if (!reachable) socket.writeDatagram(good, server, serverPort);
    if (rejected < 0) socket.writeDatagram(bad, server, serverPort);
  }
  void complete(bool ok) {
    if (!done) return;
    auto callback = std::exchange(done, {});
    deleteLater();
    callback(ok);
  }

  QHostAddress server;
  quint16 serverPort;
  std::function<void(bool)> done;
  QUdpSocket socket;
  const QByteArray good = question(false, quint16(QRandomGenerator::system()->generate()));
  const QByteArray bad = question(true, quint16(QRandomGenerator::system()->generate()));
  bool reachable = false;
  int rejected = -1;
};
} // namespace PortableDns
