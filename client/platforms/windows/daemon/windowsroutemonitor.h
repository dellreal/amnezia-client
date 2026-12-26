/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#ifndef WINDOWSROUTEMONITOR_H
#define WINDOWSROUTEMONITOR_H

#include <WS2tcpip.h>
#include <iphlpapi.h>
#include <windows.h>
#include <winsock2.h>
#include <ws2ipdef.h>

#include <functional>
#include <QHash>
#include <QSet>
#include <QMap>
#include <QObject>

#include "ipaddress.h"

class WindowsRouteMonitor final : public QObject {
  Q_OBJECT

 public:
  WindowsRouteMonitor(quint64 luid, QObject* parent);
  ~WindowsRouteMonitor();

  void setDetaultRouteCapture(bool enable);
  void protectResolvers(const QList<IPAddress>& resolvers) { m_resolvers = resolvers; }
  using RouteSink = std::function<bool(ULONG, const QSet<IPAddress>&)>;
  void setInternalRouter(const IPAddress& peer, RouteSink sink) {
    m_peer = peer;
    m_sink = std::move(sink);
  }

  bool setSiteRoutes(const QList<IPAddress>& prefixes,
                     const std::function<bool()>& cancelled = {});
  bool addExclusionRoute(const IPAddress& prefix);
  bool addExclusionRoutes(const QList<IPAddress>& prefixes,
                          const std::function<bool()>& cancelled = {});
  bool deleteExclusionRoute(const IPAddress& prefix);
  void flushExclusionRoutes() { m_sites.clear(); m_installedSites.clear(); m_references.clear(); flushRouteTable(m_exclusionRoutes); };

  bool ownsExclusion(const MIB_IPFORWARD_ROW2& row) const;
  quint64 getLuid() const { return m_luid; }

 public slots:
  void routeChanged();
  void scheduleRefresh();

 private:
  QList<IPAddress> m_resolvers;
  RouteSink m_sink;
  IPAddress m_peer;
  ULONG m_egress = 0;
  QSet<IPAddress> m_internalSites;
  ULONG partitionRoutes(const MIB_IPFORWARD_TABLE2* table, QSet<IPAddress>& native,
                        QSet<IPAddress>& internal) const;
  void filterRoutes(MIB_IPFORWARD_TABLE2* table, bool checkMissing = false);
  bool installRoutes(const QList<IPAddress>& prefixes, const std::function<bool()>& cancelled,
                     MIB_IPFORWARD_TABLE2* snapshot);
  bool reconcileSites(const QList<IPAddress>& sites, MIB_IPFORWARD_TABLE2* table,
                      const std::function<bool()>& cancelled);
  QList<IPAddress> m_sites;
  QSet<IPAddress> m_installedSites;
  bool m_batchRemoval = false;
  bool isRouteExcluded(const IP_ADDRESS_PREFIX* dest) const;
  static bool routeContainsDest(const IP_ADDRESS_PREFIX* route,
                                const IP_ADDRESS_PREFIX* dest);
  static QHostAddress prefixToAddress(const IP_ADDRESS_PREFIX* dest);

  void flushRouteTable(QHash<IPAddress, MIB_IPFORWARD_ROW2*>& table);
  bool updateExclusionRoute(MIB_IPFORWARD_ROW2* data, void* table);
  bool updateInterfaceMetrics(int family);
  void updateCapturedRoutes(int family);
  void updateCapturedRoutes(int family, void* table);

  QHash<IPAddress, MIB_IPFORWARD_ROW2*> m_exclusionRoutes;
  QHash<IPAddress, int> m_references;
  int m_notifications = 0;
  bool m_refreshPending = false;
  QMap<quint64, ULONG> m_interfaceMetricsIpv4;
  QMap<quint64, ULONG> m_interfaceMetricsIpv6;

  // Default route cloning
  bool m_defaultRouteCapture = false;
  QHash<IPAddress, MIB_IPFORWARD_ROW2*> m_clonedRoutes;

  const quint64 m_luid = 0;
  HANDLE m_routeHandle = INVALID_HANDLE_VALUE;
};

#endif /* WINDOWSROUTEMONITOR_H */
