#ifdef _WIN32
    #include "core/utils/windowsConnectionTiming.h"
    #include "platforms/windows/routeSync.h"
    #include <QPointer>
#endif

#include "vpnConnection.h"

#include <QDebug>
#include <QEventLoop>
#include <QFile>
#include <QHostInfo>
#include <QJsonObject>
#include <QObject>
#include <QSharedPointer>
#include <QString>
#include <QStringList>
#include <QTimer>

#include <core/configurators/openVpnConfigurator.h>
#include <core/configurators/wireguardConfigurator.h>

#ifdef AMNEZIA_DESKTOP
    #include "core/utils/ipcClient.h"
    #include <core/protocols/wireGuardProtocol.h>
    #include <QRemoteObjectPendingCallWatcher>
#endif

#ifdef Q_OS_ANDROID
    #include "platforms/android/android_controller.h"
    #include <QThread>

#endif

#if defined(Q_OS_IOS) || defined(MACOS_NE)
    #include "platforms/ios/ios_controller.h"
#endif

#include "core/utils/networkUtilities.h"
#include "core/utils/serverConfigUtils.h"
#include "vpnConnection.h"

using namespace ProtocolUtils;

VpnConnection::VpnConnection(SecureServersRepository* serversRepository, SecureAppSettingsRepository* appSettingsRepository, QObject *parent)
    : QObject(parent),
      m_serversRepository(serversRepository),
      m_appSettingsRepository(appSettingsRepository),
      m_checkTimer(this),
      m_connectionState(Vpn::ConnectionState::Disconnected)
{
#ifdef Q_OS_WIN
    m_tunnelDeadline.setSingleShot(true);
    connect(&m_tunnelDeadline, &QTimer::timeout, this, &VpnConnection::failTunnelStartup);
    m_tunnelRetry.setSingleShot(true);
    connect(&m_tunnelRetry, &QTimer::timeout, this, [this] {
        if (!m_tunnelDeadline.isActive())
            return;
        startProtocol(m_activeContainer);
    });
#endif
#if defined(Q_OS_IOS) || defined(MACOS_NE)
    m_checkTimer.setInterval(1000);
    connect(IosController::Instance(), &IosController::connectionStateChanged, this, &VpnConnection::setConnectionState);
    connect(IosController::Instance(), &IosController::bytesChanged, this, &VpnConnection::onBytesChanged);
#endif
}

VpnConnection::~VpnConnection()
{
}

void VpnConnection::onBytesChanged(quint64 receivedBytes, quint64 sentBytes)
{
    emit bytesChanged(receivedBytes, sentBytes);
}

void VpnConnection::onKillSwitchModeChanged(bool enabled)
{
#ifdef AMNEZIA_DESKTOP
    IpcClient::withInterface([enabled](QSharedPointer<IpcInterfaceReplica> iface){
        QRemoteObjectPendingReply<bool> reply = iface->refreshKillSwitch(enabled);
        if (reply.waitForFinished() && reply.returnValue())
            qDebug() << "VpnConnection::onKillSwitchModeChanged: Killswitch refreshed";
        else
            qWarning() << "VpnConnection::onKillSwitchModeChanged: Failed to execute remote refreshKillSwitch call";
    });
#endif
}

void VpnConnection::onConnectionStateChanged(Vpn::ConnectionState state)
{
#ifdef AMNEZIA_DESKTOP
    if (!m_serversRepository || !m_appSettingsRepository) {
        qCritical() << "VpnConnection::onConnectionStateChanged: repositories not initialized";
        return;
    }

#ifdef Q_OS_WIN
    const auto container = m_activeContainer;
    const auto generation = ++m_routeGeneration;
#ifdef Q_OS_WIN
    if (usesWindowsTunnel()) {
        if (state != Vpn::Connected && state != Vpn::Disconnected && state != Vpn::Error)
            return;
        auto iface = IpcClient::readyInterface();
        if (!iface) {
            qWarning() << "AWG maintenance skipped: helper unavailable";
            return;
        }
        auto watch = [this](const char *operation, QRemoteObjectPendingReply<bool> reply) {
            auto *call = new QRemoteObjectPendingCallWatcher(reply, this);
            connect(call, &QRemoteObjectPendingCallWatcher::finished, this, [operation](auto *result) {
                if (result->error() != QRemoteObjectPendingCall::NoError || !result->returnValue().toBool())
                    qWarning() << "AWG maintenance failed" << operation;
                result->deleteLater();
            });
            QTimer::singleShot(5000, call, &QObject::deleteLater);
        };
        watch("flushDns", iface->flushDns());
        if (state != Vpn::Connected)
            watch("clearSavedRoutes", iface->clearSavedRoutes());
        return;
    }
#endif
#else
    const QString defaultServerId = m_serversRepository->defaultServerId();
    DockerContainer container = DockerContainer::None;
    switch (m_serversRepository->serverKind(defaultServerId)) {
    case serverConfigUtils::ConfigType::SelfHostedAdmin: {
        const auto cfg = m_serversRepository->selfHostedAdminConfig(defaultServerId);
        if (cfg.has_value()) {
            container = cfg->defaultContainer;
        }
        break;
    }
    case serverConfigUtils::ConfigType::SelfHostedUser: {
        const auto cfg = m_serversRepository->selfHostedUserConfig(defaultServerId);
        if (cfg.has_value()) {
            container = cfg->defaultContainer;
        }
        break;
    }
    case serverConfigUtils::ConfigType::Native: {
        const auto cfg = m_serversRepository->nativeConfig(defaultServerId);
        if (cfg.has_value()) {
            container = cfg->defaultContainer;
        }
        break;
    }
    case serverConfigUtils::ConfigType::AmneziaPremiumV2:
    case serverConfigUtils::ConfigType::AmneziaFreeV3:
    case serverConfigUtils::ConfigType::ExternalPremium: {
        const auto cfg = m_serversRepository->apiV2Config(defaultServerId);
        if (cfg.has_value()) {
            container = cfg->defaultContainer;
        }
        break;
    }
    case serverConfigUtils::ConfigType::AmneziaPremiumV1:
    case serverConfigUtils::ConfigType::AmneziaFreeV2:
        break;
    case serverConfigUtils::ConfigType::Invalid:
    default:
        break;
    }

#endif
    IpcClient::withInterface([&](QSharedPointer<IpcInterfaceReplica> iface) {
        switch (state) {
            case Vpn::ConnectionState::Connected: {
#ifdef Q_OS_WIN
                if (container != DockerContainer::Xray && container != DockerContainer::SSXray
                    && !ContainerUtils::isAwgContainer(container) && container != DockerContainer::WireGuard)
#endif
                    iface->resetIpStack();

                auto flushDns = iface->flushDns();
                if (flushDns.waitForFinished() && flushDns.returnValue())
                    qDebug() << "VpnConnection::onConnectionStateChanged: Successfully flushed DNS";
                else
                    qWarning() << "VpnConnection::onConnectionStateChanged: Failed to flush DNS";

#ifdef Q_OS_WIN
                if (generation != m_routeGeneration || !m_vpnProtocol) return;
#endif
                if (!ContainerUtils::isAwgContainer(container) && container != DockerContainer::WireGuard) {
                    QString dns1 = m_vpnConfiguration.value(configKey::dns1).toString();
                    QString dns2 = m_vpnConfiguration.value(configKey::dns2).toString();

#ifdef Q_OS_MACOS
                    if (!m_appSettingsRepository->isSitesSplitTunnelingEnabled() || m_appSettingsRepository->routeMode() != amnezia::RouteMode::VpnAllExceptSites) {
                        iface->routeAddList(m_vpnProtocol->vpnGateway(), QStringList() << dns1 << dns2);
                    }
#else
                    iface->routeAddList(m_vpnProtocol->vpnGateway(), QStringList() << dns1 << dns2);
#endif

                    if (m_appSettingsRepository->isSitesSplitTunnelingEnabled()) {
                        iface->routeDeleteList(m_vpnProtocol->vpnGateway(), QStringList() << "0.0.0.0");
                        RouteMode routeMode = m_appSettingsRepository->routeMode();
                        if (routeMode == amnezia::RouteMode::VpnOnlyForwardSites) {
#ifdef Q_OS_WIN
                            QTimer::singleShot(1000, this, [this, routeMode, generation] {
                                if (generation == m_routeGeneration && m_vpnProtocol && m_connectionState == Vpn::Connected)
                                    addSitesRoutes(m_vpnProtocol->vpnGateway(), routeMode);
                            });
#else
                            QTimer::singleShot(1000, m_vpnProtocol.data(),
                                               [this, routeMode]() { addSitesRoutes(m_vpnProtocol->vpnGateway(), routeMode); });
#endif
                        } else if (routeMode == amnezia::RouteMode::VpnAllExceptSites) {
                            iface->routeAddList(m_vpnProtocol->vpnGateway(), QStringList() << "0.0.0.0/1");
                            iface->routeAddList(m_vpnProtocol->vpnGateway(), QStringList() << "128.0.0.0/1");

                            iface->routeAddList(m_vpnProtocol->routeGateway(), QStringList() << remoteAddress());
#ifdef Q_OS_MACOS
                            iface->routeAddList(m_vpnProtocol->routeGateway(), QStringList() << dns1 << dns2);
#endif
                            addSitesRoutes(m_vpnProtocol->routeGateway(), routeMode);
                        }
                    }
                }
            } break;
            case Vpn::ConnectionState::Disconnected:
            case Vpn::ConnectionState::Error: {
                auto flushDns = iface->flushDns();
                if (flushDns.waitForFinished() && flushDns.returnValue())
                    qDebug() << "VpnConnection::onConnectionStateChanged: Successfully flushed DNS";
                else
                    qWarning() << "VpnConnection::onConnectionStateChanged: Failed to flush DNS";

#ifdef Q_OS_WIN
                if (container == DockerContainer::Xray || container == DockerContainer::SSXray) break;
#endif
                auto clearSavedRoutes = iface->clearSavedRoutes();
                if (clearSavedRoutes.waitForFinished() && clearSavedRoutes.returnValue())
                    qDebug() << "VpnConnection::onConnectionStateChanged: Successfully cleared saved routes";
                else
                    qWarning() << "VpnConnection::onConnectionStateChanged: Failed to clear saved routes";
            } break;
            default:
                break;
        }
    });
#endif

#if defined(Q_OS_IOS) || defined(MACOS_NE)
    if (state == Vpn::ConnectionState::Connected ||
        state == Vpn::ConnectionState::Connecting ||
        state == Vpn::ConnectionState::Reconnecting) {
        m_checkTimer.start();
    } else {
        m_checkTimer.stop();
    }
#endif
}

const QString &VpnConnection::remoteAddress() const
{
    return m_remoteAddress;
}

void VpnConnection::setRepositories(SecureServersRepository* serversRepository, SecureAppSettingsRepository* appSettingsRepository)
{
    m_serversRepository = serversRepository;
    m_appSettingsRepository = appSettingsRepository;
}

void VpnConnection::addSitesRoutes(const QString &gw, amnezia::RouteMode mode)
{
#ifdef AMNEZIA_DESKTOP
    if (!m_appSettingsRepository) {
        qCritical() << "VpnConnection::addSitesRoutes: repositories not initialized";
        return;
    }

    QStringList ips;
    QStringList sites;
    const QVariantMap &m = m_appSettingsRepository->vpnSites(mode);
    for (auto i = m.constBegin(); i != m.constEnd(); ++i) {
        if (NetworkUtilities::checkIpSubnetFormat(i.key())) {
            ips.append(i.key());
        } else {
            const QStringList siteIps = SecureAppSettingsRepository::siteIpList(i.value());
            for (const QString &ip : siteIps) {
                if (NetworkUtilities::checkIpSubnetFormat(ip)) {
                    ips.append(ip);
                }
            }
            sites.append(i.key());
        }
    }
    ips.removeDuplicates();

    IpcClient::withInterface([&](QSharedPointer<IpcInterfaceReplica> iface) {
        iface->routeAddList(gw, ips);
    });

    auto remainingLookups = QSharedPointer<int>::create(sites.size());
    auto needFlush = QSharedPointer<bool>::create(false);

    // re-resolve domains
    for (const QString &site : sites) {
#ifdef Q_OS_WIN
        const auto &cbResolv = [this, site, gw, mode, ips, remainingLookups, needFlush,
                                generation = m_routeGeneration](const QHostInfo &hostInfo) {
            if (generation != m_routeGeneration || !m_vpnProtocol || m_connectionState != Vpn::Connected) return;
#else
        const auto &cbResolv = [this, site, gw, mode, ips, remainingLookups, needFlush](const QHostInfo &hostInfo) {
#endif
            QStringList resolvedIps;
            for (const QHostAddress &addr : hostInfo.addresses()) {
                if (addr.protocol() == QAbstractSocket::NetworkLayerProtocol::IPv4Protocol) {
                    resolvedIps.append(addr.toString());
                }
            }
            resolvedIps.removeDuplicates();
            qDebug() << "[SplitTunneling] resolved address count" << resolvedIps.size();

            QStringList newIps;
            for (const QString &ip : resolvedIps) {
                if (!ips.contains(ip)) {
                    IpcClient::withInterface([gw, ip](QSharedPointer<IpcInterfaceReplica> iface) {
                        iface->routeAddList(gw, QStringList() << ip);
                    });
                    newIps.append(ip);
                }
            }

            if (!newIps.isEmpty()) {
                m_appSettingsRepository->addVpnSite(mode, site, newIps);
                *needFlush = true;
            }

            if (--(*remainingLookups) > 0)
                return;

            if (!*needFlush)
                return;

            // Async flush: never waitForFinished() here — that re-enters the event loop and
            // can re-enter this QHostInfo callback until the stack overflows (0xc00000fd).
            IpcClient::withInterface([this](QSharedPointer<IpcInterfaceReplica> iface) {
                QRemoteObjectPendingReply<bool> reply = iface->flushDns();
                auto *watcher = new QRemoteObjectPendingCallWatcher(reply, this);
                QObject::connect(watcher, &QRemoteObjectPendingCallWatcher::finished, this,
                        [](QRemoteObjectPendingCallWatcher *call) {
                            if (call->error() != QRemoteObjectPendingCall::NoError
                                || !call->returnValue().toBool()) {
                                qWarning() << "VpnConnection::addSitesRoutes: Failed to flush DNS";
                            }
                            call->deleteLater();
                        });
            });
        };
        QHostInfo::lookupHost(site, this, cbResolv);
    }
#endif
}

QSharedPointer<VpnProtocol> VpnConnection::vpnProtocol() const
{
    return m_vpnProtocol;
}

void VpnConnection::disconnectSlots()
{
    if (m_vpnProtocol) {
        m_vpnProtocol->disconnect();
    }
}

ErrorCode VpnConnection::lastError() const
{
#ifdef Q_OS_ANDROID
    return ErrorCode::AndroidError;
#endif

    if (m_vpnProtocol.isNull()) {
        return ErrorCode::InternalError;
    }

    return m_vpnProtocol.data()->lastError();
}

Vpn::ConnectionState VpnConnection::connectionState() const
{
    return m_connectionState;
}

void VpnConnection::connectToVpn(const QString &serverId, DockerContainer container, const QJsonObject &vpnConfiguration)
{
    if (!m_appSettingsRepository || !m_serversRepository) {
        qCritical() << "VpnConnection::connectToVpn: repositories not initialized";
        setConnectionState(Vpn::ConnectionState::Error);
        return;
    }

    qDebug() << QString("Trying to connect to VPN, server id is %1, container is %2, route mode is")
                        .arg(serverId)
                        .arg(ContainerUtils::containerToString(container))
             << m_appSettingsRepository->routeMode();

#ifdef Q_OS_WIN
    cancelTunnelStartup();
    cancelRouteRestart();
    recordConnectionStage("resolve start");
#endif
    m_remoteAddress = NetworkUtilities::getIPAddress(vpnConfiguration.value(configKey::hostName).toString());
#ifdef Q_OS_WIN
    recordConnectionStage("resolve end");
#endif
    setConnectionState(Vpn::ConnectionState::Connecting);

    m_vpnConfiguration = vpnConfiguration;

#ifdef AMNEZIA_DESKTOP
    if (m_vpnProtocol) {
        disconnect(m_vpnProtocol.data(), &VpnProtocol::protocolError, this, &VpnConnection::vpnProtocolError);
        m_vpnProtocol->stop();
        m_vpnProtocol.reset();
    }
#ifdef Q_OS_WIN
    m_activeContainer = container;
#endif
    appendKillSwitchConfig();
#endif

#ifdef Q_OS_WIN
    reloadRoutes(false);
    recordConnectionStage("split start");
#endif
    appendSplitTunnelingConfig();
    startProtocol(container);
}

void VpnConnection::startProtocol(DockerContainer container)
{
#if !defined(Q_OS_ANDROID) && !defined(Q_OS_IOS) && !defined(MACOS_NE)
    #ifdef Q_OS_WIN
    m_vpnProtocol.reset(makeProtocol(container, m_vpnConfiguration));
    #else
    m_vpnProtocol.reset(VpnProtocol::factory(container, m_vpnConfiguration));
    #endif
    if (!m_vpnProtocol) {
        setConnectionState(Vpn::ConnectionState::Error);
        return;
    }
    m_vpnProtocol->prepare();
#elif defined Q_OS_ANDROID
    androidVpnProtocol = createDefaultAndroidVpnProtocol();
    createAndroidConnections();

    m_vpnProtocol.reset(androidVpnProtocol);
#elif defined Q_OS_IOS || defined(MACOS_NE)
    Proto proto = ContainerUtils::defaultProtocol(container);
    IosController::Instance()->connectVpn(proto, m_vpnConfiguration);
    connect(&m_checkTimer, &QTimer::timeout, IosController::Instance(), &IosController::checkStatus);
    return;
#endif

#ifdef Q_OS_WIN
    const auto startingProtocol = m_vpnProtocol;
#ifdef Q_OS_WIN
    if (usesWindowsTunnel())
        qInfo() << "AWG startup attempt" << m_tunnelRetries + 1;
#endif
#endif
    createProtocolConnections();

#ifdef Q_OS_WIN
    if (startingProtocol != m_vpnProtocol)
        return;
    if (usesWindowsTunnel() && !m_tunnelDeadline.isActive())
        m_tunnelDeadline.start(90000);
#endif
    if (ErrorCode err = m_vpnProtocol->start(); err != ErrorCode::NoError) {
        setConnectionState(Vpn::ConnectionState::Error);
        emit vpnProtocolError(err);
    }
}

void VpnConnection::createProtocolConnections()
{
    connect(m_vpnProtocol.data(), &VpnProtocol::protocolError, this, &VpnConnection::vpnProtocolError);
    connect(m_vpnProtocol.data(), &VpnProtocol::connectionStateChanged, this, &VpnConnection::setConnectionState);
    connect(m_vpnProtocol.data(), SIGNAL(bytesChanged(quint64, quint64)), this, SLOT(onBytesChanged(quint64, quint64)));

#ifdef AMNEZIA_DESKTOP
    IpcClient::withInterface([this](QSharedPointer<IpcInterfaceReplica> rep) {
        connect(rep.data(), &IpcInterfaceReplica::networkChanged, this, &VpnConnection::reconnectToVpn,
                Qt::ConnectionType(Qt::QueuedConnection | Qt::UniqueConnection));
        connect(rep.data(), &IpcInterfaceReplica::wakeup, this, &VpnConnection::reconnectToVpn,
                Qt::ConnectionType(Qt::QueuedConnection | Qt::UniqueConnection));
    });
#endif
}

void VpnConnection::appendKillSwitchConfig()
{
    if (!m_appSettingsRepository) {
        qCritical() << "VpnConnection::appendKillSwitchConfig: repositories not initialized";
        return;
    }

    m_vpnConfiguration.insert(configKey::killSwitchOption, QVariant(m_appSettingsRepository->isKillSwitchEnabled()).toString());
    m_vpnConfiguration.insert(configKey::allowedDnsServers, QVariant(m_appSettingsRepository->getAllowedDnsServers()).toJsonValue());
}

void VpnConnection::appendSplitTunnelingConfig()
{
    if (!m_appSettingsRepository) {
        qCritical() << "VpnConnection::appendSplitTunnelingConfig: repositories not initialized";
        return;
    }

    bool allowSiteBasedSplitTunneling = true;

    // this block is for old native configs and for old self-hosted configs
    auto protocolName = m_vpnConfiguration.value(configKey::vpnProto).toString();
    if (protocolName == ProtocolUtils::protoToString(Proto::Awg) || protocolName == ProtocolUtils::protoToString(Proto::WireGuard)) {
        allowSiteBasedSplitTunneling = false;
        auto configData = m_vpnConfiguration.value(protocolName + "_config_data").toObject();
        if (configData.value(configKey::allowedIps).isString()) {
            QJsonArray allowedIpsJsonArray = QJsonArray::fromStringList(configData.value(configKey::allowedIps).toString().split(", "));
            configData.insert(configKey::allowedIps, allowedIpsJsonArray);
            m_vpnConfiguration.insert(protocolName + "_config_data", configData);
        } else if (configData.value(configKey::allowedIps).isUndefined()) {
            auto nativeConfig = configData.value(configKey::config).toString();
            auto nativeConfigLines = nativeConfig.split("\n");
            for (auto &line : nativeConfigLines) {
                auto allowedIpsString = line.split("=", Qt::KeepEmptyParts);
                if (allowedIpsString.size() >= 2 && allowedIpsString.first().trimmed() == QStringLiteral("AllowedIPs")) {
                    QJsonArray allowedIpsJsonArray;
                    const QString allowedIps = allowedIpsString.mid(1).join(QStringLiteral("=")).trimmed();
                    for (const QString &allowedIp : allowedIps.split(",", Qt::SkipEmptyParts)) {
                        allowedIpsJsonArray.append(allowedIp.trimmed());
                    }
                    configData.insert(configKey::allowedIps, allowedIpsJsonArray);
                    m_vpnConfiguration.insert(protocolName + "_config_data", configData);
                    break;
                }
            }
        }

        if (configData.value(configKey::persistentKeepAlive).isUndefined()) {
            auto nativeConfig = configData.value(configKey::config).toString();
            auto nativeConfigLines = nativeConfig.split("\n");
            for (auto &line : nativeConfigLines) {
                auto persistentKeepaliveString = line.split("=", Qt::KeepEmptyParts);
                if (persistentKeepaliveString.size() >= 2
                        && persistentKeepaliveString.first().trimmed() == QStringLiteral("PersistentKeepalive")) {
                    configData.insert(configKey::persistentKeepAlive,
                                      persistentKeepaliveString.mid(1).join(QStringLiteral("=")).trimmed());
                    m_vpnConfiguration.insert(protocolName + "_config_data", configData);
                    break;
                }
            }
        }

        QJsonArray allowedIpsJsonArray = configData.value(configKey::allowedIps).toArray();
        if (allowedIpsJsonArray.contains("0.0.0.0/0") && allowedIpsJsonArray.contains("::/0")) {
            allowSiteBasedSplitTunneling = true;
        }
    }

    amnezia::RouteMode routeMode = amnezia::RouteMode::VpnAllSites;
    QJsonArray sitesJsonArray;
    if (m_appSettingsRepository->isSitesSplitTunnelingEnabled()) {
        routeMode = m_appSettingsRepository->routeMode();

        if (allowSiteBasedSplitTunneling) {
            QStringList sites;
            const QVariantMap &m = m_appSettingsRepository->vpnSites(routeMode);
            for (auto i = m.constBegin(); i != m.constEnd(); ++i) {
                if (NetworkUtilities::checkIpSubnetFormat(i.key())) {
                    sites.append(i.key());
                } else {
                    const QStringList siteIps = SecureAppSettingsRepository::siteIpList(i.value());
                    for (const QString &ip : siteIps) {
                        if (NetworkUtilities::checkIpSubnetFormat(ip)) {
                            sites.append(ip);
                        }
                    }
                }
            }
            sites.removeDuplicates();
            for (const auto &site : sites) {
                sitesJsonArray.append(site);
            }

            if (sitesJsonArray.isEmpty()) {
                routeMode = amnezia::RouteMode::VpnAllSites;
            } else if (routeMode == amnezia::RouteMode::VpnOnlyForwardSites) {
                // Allow traffic to Amnezia DNS
                sitesJsonArray.append(m_vpnConfiguration.value(configKey::dns1).toString());
                sitesJsonArray.append(m_vpnConfiguration.value(configKey::dns2).toString());
            }
        }
    }

    m_vpnConfiguration.insert(configKey::splitTunnelType, routeMode);
#ifdef Q_OS_WIN
    recordConnectionStage("split ready", sitesJsonArray.size());
#endif
    m_vpnConfiguration.insert(configKey::splitTunnelSites, sitesJsonArray);

    amnezia::AppsRouteMode appsRouteMode = amnezia::AppsRouteMode::VpnAllApps;
    QJsonArray appsJsonArray;
    if (m_appSettingsRepository->isAppsSplitTunnelingEnabled()) {
        appsRouteMode = m_appSettingsRepository->appsRouteMode();

        auto apps = m_appSettingsRepository->vpnApps(appsRouteMode);
        for (const auto &app : apps) {
            appsJsonArray.append(app.appPath.isEmpty() ? app.packageName : app.appPath);
        }

        if (appsJsonArray.isEmpty()) {
            appsRouteMode = amnezia::AppsRouteMode::VpnAllApps;
        }
    }

    m_vpnConfiguration.insert(configKey::appSplitTunnelType, appsRouteMode);
    m_vpnConfiguration.insert(configKey::splitTunnelApps, appsJsonArray);

    qDebug() << QString("Site split tunneling is %1, route mode is %2")
                        .arg(m_appSettingsRepository->isSitesSplitTunnelingEnabled() ? "enabled" : "disabled")
                        .arg(routeMode);
    qDebug() << QString("App split tunneling is %1, route mode is %2")
                        .arg(m_appSettingsRepository->isAppsSplitTunnelingEnabled() ? "enabled" : "disabled")
                        .arg(appsRouteMode);
}

#ifdef Q_OS_ANDROID
void VpnConnection::restoreConnection()
{
    createAndroidConnections();

    m_vpnProtocol.reset(androidVpnProtocol);

    createProtocolConnections();
}

void VpnConnection::createAndroidConnections()
{
    androidVpnProtocol = createDefaultAndroidVpnProtocol();

    connect(AndroidController::instance(), &AndroidController::connectionStateChanged, androidVpnProtocol,
            &AndroidVpnProtocol::setConnectionState);
    connect(AndroidController::instance(), &AndroidController::statisticsUpdated, androidVpnProtocol, &AndroidVpnProtocol::setBytesChanged);
}

AndroidVpnProtocol *VpnConnection::createDefaultAndroidVpnProtocol()
{
    return new AndroidVpnProtocol(m_vpnConfiguration);
}
#endif

QString VpnConnection::bytesPerSecToText(quint64 bytes)
{
    double mbps = bytes * 8 / 1e6;
    return QString("%1 %2").arg(QString::number(mbps, 'f', 2)).arg(tr("Mbps")); // Mbit/s
}

#ifdef Q_OS_WIN
bool VpnConnection::usesWindowsTunnel() const
{
    return ContainerUtils::isAwgContainer(m_activeContainer) || m_activeContainer == DockerContainer::WireGuard;
}

void VpnConnection::cancelTunnelStartup()
{
    m_tunnelDeadline.stop();
    m_tunnelRetry.stop();
    m_tunnelRetries = 0;
}

void VpnConnection::failTunnelStartup()
{
    cancelTunnelStartup();
    const auto protocol = m_vpnProtocol;
    if (!protocol)
        return;
    disconnect(protocol.data(), nullptr, this, nullptr);
    protocol->stop();
    protocol->setLastError(ErrorCode::AmneziaServiceConnectionFailed);
#ifdef Q_OS_WIN
    emit vpnProtocolError(ErrorCode::AmneziaServiceConnectionFailed);
#endif
    setConnectionState(Vpn::Error);
}

void VpnConnection::importRoutes()
{
    if (!reloadRoutes(true))
        emit routesImported({ }, true);
}

bool VpnConnection::refreshTunnel(bool manual, const QByteArray &digest)
{
    if (m_refreshingTunnel)
        return false;
    m_refreshingTunnel = true;
    m_manualRestart = manual;
    const QPointer<VpnConnection> self(this);
    const QPointer<VpnProtocol> protocol(m_vpnProtocol.data());
    m_vpnProtocol->refreshSites(m_vpnConfiguration, !manual, [self, protocol, manual, digest](bool ok) {
        if (!self || !protocol || self->m_vpnProtocol.data() != protocol || !self->m_refreshingTunnel)
            return;
        self->m_refreshingTunnel = false;
        if (self->m_connectionState != Vpn::Connected) {
            if (manual) emit self->routesImported({}, true);
            return;
        }
        if (ok) {
            if (!digest.isEmpty()) emit self->routesImported(digest, manual);
            return;
        }
        qWarning() << "Tunnel refresh failed or timed out, restarting";
        if (!self->reloadRoutes(manual, true)) {
            if (manual) emit self->routesImported({}, true);
            self->restartTunnel();
        }
    });
    return true;
}

bool VpnConnection::reloadRoutes(bool manual, bool forceRestart)
{
    if (!m_appSettingsRepository || m_routeFolder.isEmpty() || m_routeRestart
        || m_appSettingsRepository->routeMode() != RouteMode::VpnAllExceptSites
        || (!manual && !m_appSettingsRepository->isSitesSplitTunnelingEnabled()))
        return false;
    if (manual && m_connectionState != Vpn::Connected && m_connectionState != Vpn::Disconnected
        && m_connectionState != Vpn::Error)
        return false;
    if (!manual && RouteSync::awaitingFirstDownload(m_routeFolder))
        return false;
    const auto lists = RouteSync::prepareImport(m_routeFolder, m_appSettingsRepository->manualDirectSites());
    if (lists.digest.isEmpty()) {
        if (!manual)
            emit routesImported({ }, false);
        return false;
    }
    const auto apply = [this, lists, manual] {
        const bool success = m_appSettingsRepository->importDirectSites(lists.sites);
        emit routesImported(success ? lists.digest : QByteArray(), manual);
    };
    if (m_connectionState != Vpn::Connected) {
        apply();
        return true;
    }
    if (!m_vpnProtocol)
        return false;
    if (!forceRestart && usesWindowsTunnel()) {
        if (m_refreshingTunnel)
            return false;
        auto previous = m_vpnConfiguration;
        if (!m_appSettingsRepository->importDirectSites(lists.sites))
            return false;
        appendSplitTunnelingConfig();
        if (previous.value(configKey::splitTunnelType).toInt() == 2)
            previous.insert(configKey::splitTunnelSites, m_vpnConfiguration.value(configKey::splitTunnelSites));
        if (previous == m_vpnConfiguration)
            return refreshTunnel(manual, lists.digest);
    }
    m_routeRestart = new QTimer(this);
    m_routeRestart->setSingleShot(true);
    connect(m_routeRestart, &QTimer::timeout, this, [this, apply] {
        const bool stopped = m_vpnProtocol && m_vpnProtocol->isDisconnected();
        if (!stopped) {
            cancelRouteRestart();
            setConnectionState(Vpn::Error);
            return;
        }
        m_routeRestart->deleteLater();
        m_routeRestart = nullptr;
        m_vpnProtocol.reset();
        apply();
        appendSplitTunnelingConfig();
        startProtocol(m_activeContainer);
    });
    m_manualRestart = manual;
    m_routeRestart->start(20000);
    setConnectionState(Vpn::Reconnecting);
    m_vpnProtocol->stop();
    return true;
}

void VpnConnection::restartTunnel()
{
    setConnectionState(Vpn::Reconnecting);
    disconnect(m_vpnProtocol.data(), nullptr, this, nullptr);
    m_vpnProtocol->stop();
    m_vpnProtocol.reset();
    startProtocol(m_activeContainer);
}

void VpnConnection::cancelRouteRestart()
{
    if (m_refreshingTunnel) {
        m_refreshingTunnel = false;
        if (m_manualRestart) emit routesImported({}, true);
    }
    if (!m_routeRestart)
        return;
    m_routeRestart->stop();
    m_routeRestart->deleteLater();
    m_routeRestart = nullptr;
    emit routesImported({ }, m_manualRestart);
}
#endif

void VpnConnection::reconnectToVpn() {
    if (m_vpnProtocol.isNull())
        return;

    if (m_connectionState != Vpn::ConnectionState::Connected) {
        qWarning() << QString("Reconnect triggered on %1 during inappropriate state: %2; ignoring slot")
                              .arg(QMetaEnum::fromType<Vpn::ConnectionState>().valueToKey(m_connectionState));
        return;
    }

#ifdef Q_OS_WIN
    if (m_refreshingTunnel || reloadRoutes(false))
        return;
    if (usesWindowsTunnel()) {
        refreshTunnel(false, {});
        return;
    }
#endif
    qDebug() << "Reconnect triggered. Reconnecting to the server";

    setConnectionState(Vpn::ConnectionState::Reconnecting);

    m_vpnProtocol->stop();
    if (ErrorCode err = m_vpnProtocol->start(); err != ErrorCode::NoError) {
        setConnectionState(Vpn::ConnectionState::Error);
        emit vpnProtocolError(err);
    }
}

void VpnConnection::disconnectFromVpn()
{
#ifdef Q_OS_WIN
    cancelTunnelStartup();
    cancelRouteRestart();
#endif
#if defined(Q_OS_IOS) || defined(MACOS_NE)
    // iOS/macOS NE use IosController directly; m_vpnProtocol is not set there.
    IosController::Instance()->disconnectVpn();
    disconnect(&m_checkTimer, &QTimer::timeout, IosController::Instance(), &IosController::checkStatus);
#endif

    if (m_vpnProtocol.isNull()) {
        setConnectionState(Vpn::ConnectionState::Disconnected);
        return;
    }

    setConnectionState(Vpn::ConnectionState::Disconnecting);

#ifdef Q_OS_ANDROID
    auto *const connection = new QMetaObject::Connection;
    *connection = connect(AndroidController::instance(), &AndroidController::vpnStateChanged, this,
                          [this, connection](AndroidController::ConnectionState state) {
                              if (state == AndroidController::ConnectionState::DISCONNECTED) {
                                  setConnectionState(Vpn::ConnectionState::Disconnected);
                                  disconnect(*connection);
                                  delete connection;
                              }
                          });
#endif

#ifdef Q_OS_WIN
    if (usesWindowsTunnel()) {
        const auto stopping = m_vpnProtocol;
        disconnect(stopping.data(), nullptr, this, nullptr);
        m_vpnProtocol.reset();
        stopping->stop();
        setConnectionState(Vpn::Disconnected);
        return;
    }
#endif
    m_vpnProtocol->stop();

#if !defined(Q_OS_ANDROID) && !defined(AMNEZIA_DESKTOP)
    m_vpnProtocol->deleteLater();
#endif

    m_vpnProtocol = nullptr;
#ifdef Q_OS_WIN
    if (usesWindowsTunnel() && m_connectionState == Vpn::Disconnecting)
        setConnectionState(Vpn::Disconnected);
#endif
}

void VpnConnection::setConnectionState(Vpn::ConnectionState state) {
#ifdef Q_OS_WIN
    if (m_refreshingTunnel && (state == Vpn::Disconnected || state == Vpn::Error))
        cancelRouteRestart();
    if (state == Vpn::Connected || state == Vpn::Error)
        cancelTunnelStartup();
    if (state == Vpn::Disconnected && m_tunnelDeadline.isActive()) {
        if (m_tunnelRetries >= 2) {
            failTunnelStartup();
            return;
        }
        disconnect(m_vpnProtocol.data(), nullptr, this, nullptr);
        m_vpnProtocol->stop();
        ++m_tunnelRetries;
        m_tunnelRetry.start(2000 * m_tunnelRetries);
        return;
    }
    if (m_routeRestart) {
        if (state == Vpn::Disconnecting)
            return;
        if (state == Vpn::Disconnected) {
            const QPointer<QTimer> routeRestart = m_routeRestart;
            if (!routeRestart->isActive())
                return;
            routeRestart->stop();
            onConnectionStateChanged(state);
            if (routeRestart && m_routeRestart == routeRestart) {
                routeRestart->start(0);
            } else if (m_connectionState == Vpn::Disconnecting && !m_vpnProtocol) {
                m_connectionState = Vpn::Disconnected;
                emit connectionStateChanged(m_connectionState);
            }
            return;
        }
        if (state == Vpn::Error)
            cancelRouteRestart();
    }
#endif
    onConnectionStateChanged(state);

    if (state == Vpn::Disconnected && m_connectionState == Vpn::Reconnecting)
        return;

    m_connectionState = state;
    emit connectionStateChanged(state);
}
