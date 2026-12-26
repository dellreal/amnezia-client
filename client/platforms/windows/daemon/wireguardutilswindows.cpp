/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#include "wireguardutilswindows.h"
#include "portableStartup.h"

#include <WS2tcpip.h>
#include <iphlpapi.h>
#include <windows.h>
#include <winsock2.h>
#include <ws2ipdef.h>

#include <QFileInfo>
#include <QCoreApplication>
#include <algorithm>

#include "leakdetector.h"
#include "logger.h"
#include "windowsfirewall.h"
#include "portableDnsGuard.h"
#include "portableDnsPolicy.h"
#include "dnsutilswindows.h"

#pragma comment(lib, "iphlpapi.lib")

namespace {
Logger logger("WireguardUtilsWindows");
};  // namespace

std::unique_ptr<WireguardUtilsWindows> WireguardUtilsWindows::create(
    WindowsFirewall* fw, QObject* parent) {
  if (!fw) {
    logger.error() << "WireguardUtilsWindows::create: no wfp handle";
    return {};
  }

  // Can't use make_unique here as the Constructor is private :(
  auto utils = new WireguardUtilsWindows(parent, fw);
  return std::unique_ptr<WireguardUtilsWindows>(utils);
}

WireguardUtilsWindows::WireguardUtilsWindows(QObject* parent, WindowsFirewall* fw)
    : WireguardUtils(parent), m_tunnel(this), m_firewall(fw) {
  MZ_COUNT_CTOR(WireguardUtilsWindows);
  logger.debug() << "WireguardUtilsWindows created.";

  connect(&m_tunnel, &WindowsTunnelService::backendFailure, this,
          [&] { emit backendFailure(); });
}

WireguardUtilsWindows::~WireguardUtilsWindows() {
  MZ_COUNT_DTOR(WireguardUtilsWindows);
  logger.debug() << "WireguardUtilsWindows destroyed.";
}

QList<WireguardUtils::PeerStatus> WireguardUtilsWindows::getPeerStatus() {
  QString reply = m_tunnel.uapiCommand("get=1");
  PeerStatus status;
  QList<PeerStatus> peerList;
  for (const QString& line : reply.split('\n')) {
    int eq = line.indexOf('=');
    if (eq <= 0) {
      continue;
    }
    QString name = line.left(eq);
    QString value = line.mid(eq + 1);

    if (name == "public_key") {
      if (!status.m_pubkey.isEmpty()) {
        peerList.append(status);
      }
      QByteArray pubkey = QByteArray::fromHex(value.toUtf8());
      status = PeerStatus(pubkey.toBase64());
    }

    if (name == "tx_bytes") {
      status.m_txBytes = value.toDouble();
    }
    if (name == "rx_bytes") {
      status.m_rxBytes = value.toDouble();
    }
    if (name == "last_handshake_time_sec") {
      status.m_handshake += value.toLongLong() * 1000;
    }
    if (name == "last_handshake_time_nsec") {
      status.m_handshake += value.toLongLong() / 1000000;
    }
  }
  if (!status.m_pubkey.isEmpty()) {
    peerList.append(status);
  }

  return peerList;
}

bool WireguardUtilsWindows::addInterface(const InterfaceConfig& config) {
  QStringList addresses;
  for (const IPAddress& ip : config.m_allowedIPAddressRanges) {
    addresses.append(ip.toString());
  }

  QMap<QString, QString> extraConfig;
  extraConfig["Table"] = "off";
  QString configString = config.toWgConf(extraConfig);
  if (configString.isEmpty()) {
    logger.error() << "Failed to create a config file";
    return false;
  }

  // We don't want to pass a peer just yet, that will happen later with
  // a UAPI command in WireguardUtilsWindows::updatePeer(), so truncate
  // the config file to remove the [Peer] section.
  qsizetype peerStart = configString.indexOf("[Peer]", 0, Qt::CaseSensitive);
  if (peerStart >= 0) {
    configString.truncate(peerStart);
  }

  if (!m_tunnel.start(configString)) {
    logger.error() << "Failed to activate the tunnel service";
    return false;
  }

  // Determine the interface LUID
  NET_LUID luid;
  QString ifAlias = interfaceName();
  DWORD result = ConvertInterfaceAliasToLuid((wchar_t*)ifAlias.utf16(), &luid);
  for (int retry = 0; result != NO_ERROR && retry < 20 && m_tunnel.isRunning(); ++retry) {
    Sleep(100);
    result = ConvertInterfaceAliasToLuid((wchar_t*)ifAlias.utf16(), &luid);
  }
  if (result != NO_ERROR) {
    portable::startupStage("adapter-failed", result);
    m_tunnel.stop();
    return false;
  }
  portable::startupStage("adapter-ready");
  m_ownedRoutes.clear();
  m_luid = luid.Value;
  m_routeMonitor = new WindowsRouteMonitor(luid.Value, this);
  const bool fullIPv4 = std::any_of(config.m_allowedIPAddressRanges.cbegin(),
                                    config.m_allowedIPAddressRanges.cend(), [](const IPAddress& prefix) {
    return prefix.type() == QAbstractSocket::IPv4Protocol && prefix.prefixLength() == 0;
  });
  const auto dir = QCoreApplication::applicationDirPath();
  const bool internal = QFileInfo::exists(dir + "/internal-router.enabled");
  if (fullIPv4 && !config.m_serverIpv4AddrIn.isEmpty() && internal) {
    if (config.m_hopType == InterfaceConfig::SingleHop && !config.m_primaryDnsServer.isEmpty()) {
      m_dnsGuard = std::make_unique<PortableDnsGuard>();
      const DWORD error = m_dnsGuard->start(luid.Value);
      if (error != ERROR_SUCCESS) {
        logger.error() << "DNS protection failed" << error;
        deleteInterface();
        return false;
      }
      m_checkDns = PortableDns::managedPair(config.m_primaryDnsServer, config.m_secondaryDnsServer);
      QStringList servers{config.m_primaryDnsServer, config.m_secondaryDnsServer};
      if (config.m_primaryDnsServer == config.m_serverIpv4Gateway)
        servers.append(config.m_serverIpv6Gateway);
      if (m_checkDns) servers.append(QStringLiteral("8.8.8.8"));
      QList<IPAddress> protectedHosts;
      for (const auto& server : servers) {
        const QHostAddress address(server);
        if (!address.isNull() && server != config.m_serverIpv4AddrIn)
          protectedHosts.append(IPAddress(address));
      }
      m_routeMonitor->protectResolvers(protectedHosts);
    }
    m_routeMonitor->setInternalRouter(IPAddress(config.m_serverIpv4AddrIn),
      [this](ULONG index, const QSet<IPAddress>& sites) {
        QString request = QStringLiteral("routes=1\n%1\n").arg(index);
        for (const auto& site : sites)
          request += site.address().toString() + '/' + QString::number(site.prefixLength()) + '\n';
        return m_tunnel.uapiCommand(request) == "errno=0";
      });
  }

  if (config.m_killSwitchEnabled) {
    // Enable the windows firewall
    NET_IFINDEX ifindex;
    ConvertInterfaceLuidToIndex(&luid, &ifindex);
    m_firewall->allowAllTraffic();
    m_firewall->enableInterface(ifindex);
  }

  logger.debug() << "Registration completed";
  return true;
}

bool WireguardUtilsWindows::deleteInterface() {
  if (m_routeMonitor) {
    delete m_routeMonitor.data();
  }

  m_firewall->disableKillSwitch();
  m_tunnel.stop();
  m_dnsGuard.reset();
  m_checkDns = false;
  return true;
}

void WireguardUtilsWindows::checkTunnelDns(DnsUtilsWindows* dns) {
  if (!m_checkDns || !m_routeMonitor) return;
  // The monitor owns the probe, so disconnect cancels outstanding timers and sockets.
  const QHostAddress primary(QStringLiteral("100.64.0.1"));
  const QHostAddress backup(QStringLiteral("8.8.4.4"));
  new PortableDns::Probe(m_routeMonitor, primary, [this, dns, primary, backup](bool ok) {
    const QHostAddress first = ok ? primary : QHostAddress(QStringLiteral("8.8.8.8"));
    logger.info() << "Tunnel DNS validation probe" << ok << "selected" << first.toString();
    if (!dns->updateResolversForLuid(m_luid, {first, backup}))
      logger.error() << "DNS update failed, retaining backup";
  });
}

bool WireguardUtilsWindows::updatePeer(const InterfaceConfig& config) {
  QByteArray publicKey =
      QByteArray::fromBase64(qPrintable(config.m_serverPublicKey));
  QByteArray pskKey =
      QByteArray::fromBase64(qPrintable(config.m_serverPskKey));

  logger.debug() << "Configuring peer";

  // Update/create the peer config
  QString message;
  QTextStream out(&message);
  out << "set=1\n";
  out << "public_key=" << QString(publicKey.toHex()) << "\n";
  if (!config.m_serverPskKey.isNull()) {
    out << "preshared_key=" << QString(pskKey.toHex()) << "\n";
  }
  if (!config.m_serverIpv4AddrIn.isNull()) {
    out << "endpoint=" << config.m_serverIpv4AddrIn << ":";
  } else if (!config.m_serverIpv6AddrIn.isNull()) {
    out << "endpoint=[" << config.m_serverIpv6AddrIn << "]:";
  } else {
    logger.warning() << "Failed to create peer with no endpoints";
    return false;
  }
  out << config.m_serverPort << "\n";

  out << "replace_allowed_ips=true\n";
  if (!config.m_persistentKeepalive.isEmpty()) {
    out << "persistent_keepalive_interval=" << config.m_persistentKeepalive << "\n";
  }
  for (const IPAddress& ip : config.m_allowedIPAddressRanges) {
    out << "allowed_ip=" << ip.toString() << "\n";
  }

  // Exclude the server address, except for multihop exit servers.
  if (m_routeMonitor && config.m_hopType != InterfaceConfig::MultiHopExit) {
    QList<IPAddress> endpoints;
    for (const auto& address : {config.m_serverIpv4AddrIn, config.m_serverIpv6AddrIn}) {
      if (!address.isEmpty()) endpoints.append(IPAddress(address));
    }
    if (!m_routeMonitor->addExclusionRoutes(endpoints)) return false;
  }

  if (config.m_killSwitchEnabled) {
    // Enable the windows firewall for this peer.
    auto peer = config;
    if (m_checkDns) peer.m_allowedDnsServers.append(QStringLiteral("8.8.8.8"));
    if (!m_firewall->enablePeerTraffic(peer)) return false;
  }
  if (m_tunnel.uapiCommand(message) != "errno=0") {
    logger.error() << "Peer configuration failed";
    if (m_routeMonitor && config.m_hopType != InterfaceConfig::MultiHopExit) {
      for (const auto& address : {config.m_serverIpv4AddrIn, config.m_serverIpv6AddrIn}) {
        if (!address.isEmpty()) m_routeMonitor->deleteExclusionRoute(IPAddress(address));
      }
    }
    if (config.m_killSwitchEnabled) m_firewall->disablePeerTraffic(config.m_serverPublicKey);
    return false;
  }
  return true;
}

bool WireguardUtilsWindows::deletePeer(const InterfaceConfig& config) {
  QByteArray publicKey =
      QByteArray::fromBase64(qPrintable(config.m_serverPublicKey));

  // Clear exclustion routes for this peer.
  if (m_routeMonitor && config.m_hopType != InterfaceConfig::MultiHopExit) {
    for (const auto& address : {config.m_serverIpv4AddrIn, config.m_serverIpv6AddrIn}) {
      if (!address.isEmpty()) m_routeMonitor->deleteExclusionRoute(IPAddress(address));
    }
  }

  // Disable the windows firewall for this peer.
  m_firewall->disablePeerTraffic(config.m_serverPublicKey);

  QString message;
  QTextStream out(&message);
  out << "set=1\n";
  out << "public_key=" << QString(publicKey.toHex()) << "\n";
  out << "remove=true\n";

  QString reply = m_tunnel.uapiCommand(message);
  logger.debug() << "DATA:" << reply;
  return true;
}

void WireguardUtilsWindows::buildMibForwardRow(const IPAddress& prefix,
                                               void* row) {
  MIB_IPFORWARD_ROW2* entry = (MIB_IPFORWARD_ROW2*)row;
  InitializeIpForwardEntry(entry);

  // Populate the next hop
  if (prefix.type() == QAbstractSocket::IPv6Protocol) {
    InetPtonA(AF_INET6, qPrintable(prefix.address().toString()),
              &entry->DestinationPrefix.Prefix.Ipv6.sin6_addr);
    entry->DestinationPrefix.Prefix.Ipv6.sin6_family = AF_INET6;
    entry->DestinationPrefix.PrefixLength = prefix.prefixLength();
  } else {
    InetPtonA(AF_INET, qPrintable(prefix.address().toString()),
              &entry->DestinationPrefix.Prefix.Ipv4.sin_addr);
    entry->DestinationPrefix.Prefix.Ipv4.sin_family = AF_INET;
    entry->DestinationPrefix.PrefixLength = prefix.prefixLength();
  }
  entry->InterfaceLuid.Value = m_luid;
  entry->NextHop.si_family = entry->DestinationPrefix.Prefix.si_family;

  // Set the rest of the flags for a static route.
  entry->ValidLifetime = 0xffffffff;
  entry->PreferredLifetime = 0xffffffff;
  entry->Metric = 0;
  entry->Protocol = MIB_IPPROTO_NETMGMT;
  entry->Loopback = false;
  entry->AutoconfigureAddress = false;
  entry->Publish = false;
  entry->Immortal = false;
  entry->Age = 0;
}

bool WireguardUtilsWindows::updateRoutePrefix(const IPAddress& prefix) {
  if (m_routeMonitor && (prefix.prefixLength() == 0)) {
    // If we are setting up a default route, instruct the route monitor to
    // capture traffic to all non-excluded destinations
    m_routeMonitor->setDetaultRouteCapture(true);
  }
  // Build the route
  
  MIB_IPFORWARD_ROW2 entry;
  buildMibForwardRow(prefix, &entry);

  // Install the route
  DWORD result = CreateIpForwardEntry2(&entry);
  if (result == NO_ERROR) m_ownedRoutes.insert(prefix);
  if (result == ERROR_OBJECT_ALREADY_EXISTS) {
    return true;
  }

  // Case for ipv6 route with disabled ipv6
  if (prefix.address().protocol() == QAbstractSocket::IPv6Protocol
      && result == ERROR_NOT_FOUND) {
    return true;
  }

  if (result != NO_ERROR) {
    logger.error() << "Failed to create route to"
                   << prefix.toString()
                   << "result:" << result;
  }
  return result == NO_ERROR;
}

bool WireguardUtilsWindows::deleteRoutePrefix(const IPAddress& prefix) {
  if (m_routeMonitor && (prefix.prefixLength() == 0)) {
    // Deactivate the route capture feature.
    m_routeMonitor->setDetaultRouteCapture(false);
  }
  // Build the route
  
  MIB_IPFORWARD_ROW2 entry;
  buildMibForwardRow(prefix, &entry);

  // Install the route
  if (!m_ownedRoutes.contains(prefix)) return true;
  DWORD result = DeleteIpForwardEntry2(&entry);
  if (result == NO_ERROR || result == ERROR_NOT_FOUND) m_ownedRoutes.remove(prefix);
  if (result == ERROR_NOT_FOUND) {
    return true;
  }
  if (result != NO_ERROR) {
    logger.error() << "Failed to delete route to"
                   << prefix.toString()
                   << "result:" << result;
  }
  return result == NO_ERROR;
}

bool WireguardUtilsWindows::addExclusionRoute(const IPAddress& prefix) {
  return m_routeMonitor->addExclusionRoute(prefix);
}

bool WireguardUtilsWindows::addExclusionRoutes(const QList<IPAddress>& prefixes,
                          const std::function<bool()>& cancelled) {
  return m_routeMonitor && m_routeMonitor->addExclusionRoutes(prefixes, cancelled);
}

bool WireguardUtilsWindows::deleteExclusionRoute(const IPAddress& prefix) {
  return m_routeMonitor->deleteExclusionRoute(prefix);
}

bool WireguardUtilsWindows::excludeLocalNetworks(
    const QList<IPAddress>& addresses) {
  // If the interface isn't up then something went horribly wrong.
  Q_ASSERT(m_routeMonitor);
  // For each destination - attempt to exclude it from the VPN tunnel.
  bool result = true;
  for (const IPAddress& prefix : addresses) {
    if (!m_routeMonitor->addExclusionRoute(prefix)) {
      result = false;
    }
  }
  // Permit LAN traffic through the firewall.
  if (!m_firewall->enableLanBypass(addresses)) {
    result = false;
  }

  return result;
}
