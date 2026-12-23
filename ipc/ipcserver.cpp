#include "ipcserver.h"

#include <QDateTime>
#include <QDebug>
#include <QFileInfo>
#include <QHostAddress>
#include <QJsonObject>
#include <QLocalServer>
#include <QLocalSocket>
#include <QObject>
#include <QRemoteObjectHost>
#include <QRemoteObjectNode>
#include <QString>
#include <QStringList>
#include <QTcpServer>

#include "logger.h"
#include "router.h"
#include "killswitch.h"
#include "xray.h"

#ifdef Q_OS_WIN
    #include "tapcontroller_win.h"
    #include "router_win.h"
    #include "winTunReady.h"
    #include "core/utils/constants/protocolConstants.h"
    #include <QtConcurrent>
#endif


IpcServer::IpcServer(QObject *parent) : IpcInterfaceSource(parent)
{
    connect(&m_pingHelper, &PingHelper::connectionLose, this, &IpcServer::connectionLose);
}

int IpcServer::createPrivilegedProcess()
{
#ifdef MZ_DEBUG
    qDebug() << "IpcServer::createPrivilegedProcess";
#endif

    m_localpid++;

    ProcessDescriptor pd(this);

#ifdef AMNEZIA_PORTABLE
    pd.localServer->setSocketOptions(QLocalServer::UserAccessOption);
#else
    pd.localServer->setSocketOptions(QLocalServer::WorldAccessOption);
#endif

    if (!pd.localServer->listen(amnezia::getIpcProcessUrl(m_localpid))) {
        qDebug() << QString("Unable to start the server: %1.").arg(pd.localServer->errorString());
        return -1;
    }

    // Make sure any connections are handed to QtRO
    const int id = m_localpid;
    connect(pd.localServer.data(), &QLocalServer::newConnection, this, [this, id] {
        const auto it = m_processes.constFind(id);
        if (it == m_processes.cend()) return;
        const auto process = it.value();
        auto *socket = process.localServer->nextPendingConnection();
        if (!socket) return;
#ifdef Q_OS_WIN
        connect(process.ipcProcess.data(), &IpcServerProcess::started, process.localServer.data(),
                [child = process.ipcProcess.data(), listener = process.localServer.data()] {
                    if (child->isTunnel()) listener->close();
                });
        connect(socket, &QLocalSocket::disconnected, this, [this, id] {
            auto it = m_processes.find(id);
            if (it == m_processes.end()) return;
            if (!it->ipcProcess->isTunnel()) return;
            if (m_tunChild == it->ipcProcess.data()) xrayStopOwned(m_tunToken);
            it->ipcProcess->stopTunnel();
            m_processes.erase(it);
        }, Qt::QueuedConnection);
#endif
        process.serverNode->addHostSideConnection(socket);
        process.serverNode->enableRemoting(process.ipcProcess.data());
    });

    m_processes.insert(m_localpid, pd);

    return m_localpid;
}

int IpcServer::routeAddList(const QString &gw, const QStringList &ips)
{
#ifdef MZ_DEBUG
    qDebug() << "IpcServer::routeAddList";
#endif

    return Router::routeAddList(gw, ips);
}

bool IpcServer::clearSavedRoutes()
{
#ifdef MZ_DEBUG
    qDebug() << "IpcServer::clearSavedRoutes";
#endif

    return Router::clearSavedRoutes();
}

bool IpcServer::routeDeleteList(const QString &gw, const QStringList &ips)
{
#ifdef MZ_DEBUG
    qDebug() << "IpcServer::routeDeleteList";
#endif

    return Router::routeDeleteList(gw, ips);
}

bool IpcServer::flushDns()
{
#ifdef MZ_DEBUG
    qDebug() << "IpcServer::flushDns";
#endif

    return Router::flushDns();
}

void IpcServer::resetIpStack()
{
#ifdef MZ_DEBUG
    qDebug() << "IpcServer::resetIpStack";
#endif

    Router::resetIpStack();
}

bool IpcServer::checkAndInstallDriver()
{
#ifdef MZ_DEBUG
    qDebug() << "IpcServer::checkAndInstallDriver";
#endif

#ifdef Q_OS_WIN
    return TapController::checkAndSetup();
#else
    return true;
#endif
}

QStringList IpcServer::getTapList()
{
#ifdef MZ_DEBUG
    qDebug() << "IpcServer::getTapList";
#endif

#ifdef Q_OS_WIN
    return TapController::getTapList();
#else
    return QStringList();
#endif
}

void IpcServer::cleanUp()
{
#ifdef MZ_DEBUG
    qDebug() << "IpcServer::cleanUp";
#endif

    Logger::deInit();
    Logger::cleanUp();
}

void IpcServer::clearLogs()
{
#ifdef MZ_DEBUG
    qDebug() << "IpcServer::clearLogs";
#endif

    Logger::clearLogs(true);
}

bool IpcServer::createTun(const QString &dev, const QString &subnet)
{
#ifdef MZ_DEBUG
    qDebug() << "IpcServer::createTun";
#endif

    return Router::createTun(dev, subnet);
}

bool IpcServer::deleteTun(const QString &dev)
{
#ifdef MZ_DEBUG
    qDebug() << "IpcServer::deleteTun";
#endif

    return Router::deleteTun(dev);
}

bool IpcServer::updateResolvers(const QString &ifname, const QList<QHostAddress> &resolvers)
{
#ifdef MZ_DEBUG
    qDebug() << "IpcServer::updateResolvers";
#endif

    return Router::updateResolvers(ifname, resolvers);
}

bool IpcServer::restoreResolvers()
{
#ifdef MZ_DEBUG
    qDebug() << "IpcServer::restoreResolvers";
#endif

    return Router::restoreResolvers();
}

bool IpcServer::StartRoutingIpv6()
{
#ifdef MZ_DEBUG
    qDebug() << "IpcServer::StartRoutingIpv6";
#endif

    return Router::StartRoutingIpv6();
}

bool IpcServer::StopRoutingIpv6()
{
#ifdef MZ_DEBUG
    qDebug() << "IpcServer::StopRoutingIpv6";
#endif

    return Router::StopRoutingIpv6();
}

void IpcServer::setLogsEnabled(bool enabled)
{
#ifdef MZ_DEBUG
    qDebug() << "IpcServer::setLogsEnabled";
#endif

    if (enabled) {
        Logger::init(true);
    } else {
        Logger::deInit();
    }
}

bool IpcServer::startNetworkCheck(const QString& serverIpv4Gateway, const QString& deviceIpv4Address)
{
#ifdef MZ_DEBUG
    qDebug() << "IpcServer::startNetworkCheck";
#endif

    m_pingHelper.start(serverIpv4Gateway, deviceIpv4Address);
    return true;
}

bool IpcServer::stopNetworkCheck()
{
#ifdef MZ_DEBUG
    qDebug() << "IpcServer::stopNetworkCheck";
#endif

    m_pingHelper.stop();
    return true;
}

bool IpcServer::resetKillSwitchAllowedRange(QStringList ranges)
{
#ifdef MZ_DEBUG
    qDebug() << "IpcServer::resetKillSwitchAllowedRange";
#endif

    return KillSwitch::instance()->resetAllowedRange(ranges);
}

bool IpcServer::addKillSwitchAllowedRange(QStringList ranges)
{
#ifdef MZ_DEBUG
    qDebug() << "IpcServer::addKillSwitchAllowedRange";
#endif

    return KillSwitch::instance()->addAllowedRange(ranges);
}

bool IpcServer::disableAllTraffic()
{
#ifdef MZ_DEBUG
    qDebug() << "IpcServer::disableAllTraffic";
#endif

    return KillSwitch::instance()->disableAllTraffic();
}

bool IpcServer::enableKillSwitch(const QJsonObject &configStr, int vpnAdapterIndex)
{
#ifdef MZ_DEBUG
    qDebug() << "IpcServer::enableKillSwitch";
#endif

    return KillSwitch::instance()->enableKillSwitch(configStr, vpnAdapterIndex);
}

bool IpcServer::disableKillSwitch()
{
#ifdef MZ_DEBUG
    qDebug() << "IpcServer::disableKillSwitch";
#endif

    return KillSwitch::instance()->disableKillSwitch();
}

bool IpcServer::enablePeerTraffic(const QJsonObject &configStr)
{
#ifdef MZ_DEBUG
    qDebug() << "IpcServer::enablePeerTraffic";
#endif

    return KillSwitch::instance()->enablePeerTraffic(configStr);
}

bool IpcServer::refreshKillSwitch(bool enabled)
{
#ifdef MZ_DEBUG
    qDebug() << "IpcServer::refreshKillSwitch";
#endif

    return KillSwitch::instance()->refresh(enabled);
}

bool IpcServer::xrayStart(const QString& cfg)
{
#ifdef MZ_DEBUG
    qDebug() << "IpcServer::xrayStart";
#endif

#ifdef Q_OS_WIN
    releaseXrayTun(m_tunToken);
#endif
    return Xray::getInstance().start(cfg) != 0;
}

bool IpcServer::xrayStop()
{
#ifdef MZ_DEBUG
    qDebug() << "IpcServer::xrayStop";
#endif

#ifdef Q_OS_WIN
    releaseXrayTun(m_tunToken);
#endif
    return Xray::getInstance().stopAny();
}

qint64 IpcServer::xrayStartOwned(const QString& cfg)
{
#ifdef MZ_DEBUG
    qDebug() << "IpcServer::xrayStartOwned";
#endif

#ifdef Q_OS_WIN
    releaseXrayTun(m_tunToken);
#endif
    return Xray::getInstance().start(cfg);
}

bool IpcServer::xrayStopOwned(qint64 token)
{
#ifdef MZ_DEBUG
    qDebug() << "IpcServer::xrayStopOwned";
#endif

#ifdef Q_OS_WIN
    releaseXrayTun(token);
#endif
    return Xray::getInstance().stop(token);
}

#ifdef Q_OS_WIN
IpcServer::~IpcServer()
{
    releaseXrayTun(m_tunToken);
}

void IpcServer::releaseXrayTun(qint64 token)
{
    if (!token || token != m_tunToken) return;
    m_tunToken = 0;
    *m_cancel = true;
    if (m_firewallChanged && !disableKillSwitch()) qWarning() << "TUN firewall cleanup failed";
    if (m_ipv6Changed && !StartRoutingIpv6()) qWarning() << "TUN IPv6 cleanup failed";
    if (m_dnsChanged && !restoreResolvers()) qWarning() << "TUN DNS cleanup failed";
    m_firewallChanged = m_ipv6Changed = m_dnsChanged = false;
    RouterWin::Instance().releaseTun(m_tunAlias);
    if (m_tunChild) m_tunChild->stopTunnel();
    m_tunChild.clear();
    m_tunAlias.clear();
}

bool IpcServer::configureXrayTun(quint64 luid, QJsonObject policy, const QList<QHostAddress> &dns)
{
    const QString gateway = amnezia::protocols::xray::defaultLocalAddr;
    const int index = RouterWin::Instance().bindTun(m_tunAlias, gateway, luid);
    if (index <= 0) return false;
    m_dnsChanged = true;
    if (!updateResolvers(m_tunAlias, dns)) return false;
    m_firewallChanged = policy.value("killSwitchOption").toVariant().toBool();
    if (m_firewallChanged && !enableKillSwitch(policy, index)) return false;
    if (policy.value("splitTunnelType").toInt() == 0) {
        static const QStringList subnets = { "1.0.0.0/8", "2.0.0.0/7", "4.0.0.0/6", "8.0.0.0/5",
                                             "16.0.0.0/4", "32.0.0.0/3", "64.0.0.0/2", "128.0.0.0/1" };
        if (routeAddList(gateway, subnets) != subnets.size()) return false;
    }
    m_ipv6Changed = true;
    if (!StopRoutingIpv6()) return false;
    policy.insert("vpnAdapterIndex", index);
    policy.insert("vpnGateway", gateway);
    return policy.value("inetAdapterIndex").toInt() > 0 && enablePeerTraffic(policy);
}
#endif

bool IpcServer::prepareXrayTun(qint64 token, const QString &dev, const QJsonObject &policy, const QList<QHostAddress> &dns)
{
#ifdef Q_OS_WIN
    if (!token || token != xrayCurrentToken() || m_tunToken) return false;
    for (const auto &process : std::as_const(m_processes)) {
        if (!process.ipcProcess->ownsTun(dev)) continue;
        const auto luid = RouterWin::Instance().tunLuid(dev);
        if (!luid) return false;
        m_tunAlias = dev;
        m_tunChild = process.ipcProcess.data();
        m_tunToken = token;
        connect(m_tunChild.data(), &IpcServerProcess::finished, this, [this, token] {
            if (token == m_tunToken) xrayStopOwned(token);
        }, Qt::QueuedConnection);
        m_cancel = std::make_shared<std::atomic_bool>(false);
        auto *watcher = new QFutureWatcher<bool>(this);
        connect(watcher, &QFutureWatcher<bool>::finished, this, [this, watcher, token, luid, policy, dns] {
            watcher->deleteLater();
            if (token != m_tunToken) return;
            bool ready = watcher->result() && token == xrayCurrentToken() && m_tunChild && m_tunChild->ownsTun(m_tunAlias)
                         && configureXrayTun(luid, policy, dns);
            if (!ready) releaseXrayTun(token);
            emit xrayTunReady(token, ready);
        });
        watcher->setFuture(QtConcurrent::run([dev, luid, cancel = m_cancel] {
            NET_LUID id{};
            id.Value = luid;
            return assignTunAddress(dev, amnezia::protocols::xray::defaultLocalAddr, id, [cancel] { return cancel->load(); });
        }));
        return true;
    }
    qCritical() << "No live child owns this TUN";
#endif
    return false;
}

qint64 IpcServer::xrayCurrentToken()
{
#ifdef MZ_DEBUG
    qDebug() << "IpcServer::xrayCurrentToken";
#endif

    return Xray::getInstance().currentToken();
}

bool IpcServer::isTcpPortAvailable(int port)
{
#ifdef MZ_DEBUG
    qDebug() << "IpcServer::isTcpPortAvailable" << port;
#endif

    if (port < 1 || port > 65535) {
        return false;
    }

    QTcpServer server;
    const bool available = server.listen(QHostAddress::LocalHost, static_cast<quint16>(port));
    server.close();
    return available;
}
