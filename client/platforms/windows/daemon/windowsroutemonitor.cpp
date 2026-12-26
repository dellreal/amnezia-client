/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#include "windowsroutemonitor.h"

#include <algorithm>
#include <QScopeGuard>
#include <QScopedValueRollback>
#include <QThread>
#include <QTimer>
#include <QElapsedTimer>

#include "leakdetector.h"
#include "logger.h"

namespace {
Logger logger("WindowsRouteMonitor");
};  // namespace

// Attempt to mark routing entries that we create with a relatively
// high metric. This ensures that we can skip over routes of our own
// creation when processing route changes, and ensures that we give
// way to other routing entries.
constexpr const ULONG EXCLUSION_ROUTE_METRIC = 0x5e72;

// Called by the kernel on route changes - perform some basic filtering and
// invoke the routeChanged slot to do the real work.
static void routeChangeCallback(PVOID context, PMIB_IPFORWARD_ROW2 row,
                                MIB_NOTIFICATION_TYPE type) {
  WindowsRouteMonitor* monitor = (WindowsRouteMonitor*)context;
  if (!row) return;

  // Ignore route changes that we created.
  if ((row->Protocol == MIB_IPPROTO_NETMGMT) &&
      (row->Metric == EXCLUSION_ROUTE_METRIC)) {
    QMetaObject::invokeMethod(monitor, [monitor, route = *row, type] {
      if (type == MibDeleteInstance || !monitor->ownsExclusion(route))
        monitor->scheduleRefresh();
    }, Qt::QueuedConnection);
    return;
  }
  if (monitor->getLuid() == row->InterfaceLuid.Value) {
    return;
  }

  // Invoke the route changed signal to do the real work in Qt.
  QMetaObject::invokeMethod(monitor, "scheduleRefresh", Qt::QueuedConnection);
}

// Perform prefix matching comparison on IP addresses in host order.
static int prefixcmp(const void* a, const void* b, size_t bits) {
  size_t bytes = bits / 8;
  if (bytes > 0) {
    int diff = memcmp(a, b, bytes);
    if (diff != 0) {
      return diff;
    }
  }

  if (bits % 8) {
    quint8 avalue = *((const quint8*)a + bytes) >> (8 - bits % 8);
    quint8 bvalue = *((const quint8*)b + bytes) >> (8 - bits % 8);
    return avalue - bvalue;
  }

  return 0;
}

WindowsRouteMonitor::WindowsRouteMonitor(quint64 luid, QObject* parent)
    : QObject(parent), m_luid(luid) {
  MZ_COUNT_CTOR(WindowsRouteMonitor);
  logger.debug() << "WindowsRouteMonitor created.";

  NotifyRouteChange2(AF_UNSPEC, routeChangeCallback, this, FALSE, &m_routeHandle);
}

WindowsRouteMonitor::~WindowsRouteMonitor() {
  MZ_COUNT_DTOR(WindowsRouteMonitor);
  CancelMibChangeNotify2(m_routeHandle);

  flushRouteTable(m_exclusionRoutes);
  flushRouteTable(m_clonedRoutes);
  logger.debug() << "WindowsRouteMonitor destroyed.";
}

bool WindowsRouteMonitor::updateInterfaceMetrics(int family) {
  PMIB_IPINTERFACE_TABLE table;
  DWORD result = GetIpInterfaceTable(family, &table);
  if (result != NO_ERROR) {
    logger.warning() << "Failed to retrive interface table." << result;
    return false;
  }
  auto guard = qScopeGuard([&] { FreeMibTable(table); });

  // Flush the list of interfaces that are valid for routing.
  if ((family == AF_INET) || (family == AF_UNSPEC)) {
    m_interfaceMetricsIpv4.clear();
  }
  if ((family == AF_INET6) || (family == AF_UNSPEC)) {
    m_interfaceMetricsIpv6.clear();
  }

  // Rebuild the list of interfaces that are valid for routing.
  for (ULONG i = 0; i < table->NumEntries; i++) {
    MIB_IPINTERFACE_ROW* row = &table->Table[i];
    if (row->InterfaceLuid.Value == m_luid) {
      continue;
    }
    if (!row->Connected) {
      continue;
    }

    if (row->Family == AF_INET) {
      logger.debug() << "Interface" << row->InterfaceIndex
                     << "is valid for IPv4 routing";
      m_interfaceMetricsIpv4[row->InterfaceLuid.Value] = row->Metric;
    }
    if (row->Family == AF_INET6) {
      logger.debug() << "Interface" << row->InterfaceIndex
                     << "is valid for IPv6 routing";
      m_interfaceMetricsIpv6[row->InterfaceLuid.Value] = row->Metric;
    }
  }
  return true;
}

bool WindowsRouteMonitor::ownsExclusion(const MIB_IPFORWARD_ROW2& row) const {
  if (row.Protocol != MIB_IPPROTO_NETMGMT || row.Metric != EXCLUSION_ROUTE_METRIC)
    return false;
  const auto& dest = row.DestinationPrefix;
  const IPAddress key(prefixToAddress(&dest), dest.PrefixLength);
  const auto* saved = m_exclusionRoutes.value(key);
  return saved && saved->InterfaceLuid.Value &&
         saved->InterfaceLuid.Value == row.InterfaceLuid.Value &&
         memcmp(&saved->NextHop, &row.NextHop, sizeof(SOCKADDR_INET)) == 0;
}

bool WindowsRouteMonitor::updateExclusionRoute(MIB_IPFORWARD_ROW2* data,
                                               void* ptable) {
  PMIB_IPFORWARD_TABLE2 table = reinterpret_cast<PMIB_IPFORWARD_TABLE2>(ptable);
  SOCKADDR_INET nexthop = {};
  quint64 bestLuid = 0;
  int bestMatch = -1;
  ULONG bestMetric = ULONG_MAX;

  nexthop.si_family = data->DestinationPrefix.Prefix.si_family;
  for (ULONG i = 0; i < table->NumEntries; i++) {
    MIB_IPFORWARD_ROW2* row = &table->Table[i];
    // Ignore routes into the VPN interface.
    if (row->InterfaceLuid.Value == m_luid) {
      continue;
    }
    if (row->DestinationPrefix.PrefixLength < bestMatch) {
      continue;
    }
    // Ignore routes of our own creation.
    if (ownsExclusion(*row)) {
      continue;
    }

    // Check if the routing table entry matches the destination.
    if (!routeContainsDest(&row->DestinationPrefix, &data->DestinationPrefix)) {
      continue;
    }

    // Compute the combined interface and routing metric.
    ULONG routeMetric = row->Metric;
    if (data->DestinationPrefix.Prefix.si_family == AF_INET6) {
      if (!m_interfaceMetricsIpv6.contains(row->InterfaceLuid.Value)) {
        continue;
      }
      routeMetric += m_interfaceMetricsIpv6[row->InterfaceLuid.Value];
    } else if (data->DestinationPrefix.Prefix.si_family == AF_INET) {
      if (!m_interfaceMetricsIpv4.contains(row->InterfaceLuid.Value)) {
        continue;
      }
      routeMetric += m_interfaceMetricsIpv4[row->InterfaceLuid.Value];
    } else {
      // Unsupported destination address family.
      continue;
    }
    if (routeMetric < row->Metric) {
      routeMetric = ULONG_MAX;
    }

    // Prefer routes with lower metric if we find multiple matches
    // with the same prefix length.
    if ((row->DestinationPrefix.PrefixLength == bestMatch) &&
        (routeMetric >= bestMetric)) {
      continue;
    }

    // If we got here, then this is the longest prefix match so far.
    memcpy(&nexthop, &row->NextHop, sizeof(SOCKADDR_INET));
    bestMatch = row->DestinationPrefix.PrefixLength;
    bestMetric = routeMetric;
    if (bestMatch == data->DestinationPrefix.PrefixLength) {
      bestLuid = 0;  // Don't write to the table if we find an exact match.
    } else {
      bestLuid = row->InterfaceLuid.Value;
    }
  }

  if (bestMatch < 0 && !data->InterfaceLuid.Value) return false;

  // If neither the interface nor next-hop have changed, then do nothing.
  if (data->InterfaceLuid.Value == bestLuid &&
      memcmp(&nexthop, &data->NextHop, sizeof(SOCKADDR_INET)) == 0) {
    return true;
  }

  // Delete the previous routing table entry, if any.
  if (data->InterfaceLuid.Value != 0) {
    DWORD result = DeleteIpForwardEntry2(data);
    if ((result != NO_ERROR) && (result != ERROR_NOT_FOUND)) {
      logger.error() << "Failed to delete route:" << result;
      return false;
    }
  }

  // Update the routing table entry.
  data->InterfaceLuid.Value = bestLuid;
  memcpy(&data->NextHop, &nexthop, sizeof(SOCKADDR_INET));
  if (data->InterfaceLuid.Value != 0) {
    DWORD result = CreateIpForwardEntry2(data);
    if (result != NO_ERROR) {
      logger.error() << "Failed to update route:" << result;
      data->InterfaceLuid.Value = 0;
      return false;
    }
  }
  return bestMatch >= 0;
}

// static
bool WindowsRouteMonitor::routeContainsDest(const IP_ADDRESS_PREFIX* route,
                                            const IP_ADDRESS_PREFIX* dest) {
  if (route->Prefix.si_family != dest->Prefix.si_family) {
    return false;
  }
  if (route->PrefixLength > dest->PrefixLength) {
    return false;
  }
  if (route->Prefix.si_family == AF_INET) {
    return prefixcmp(&route->Prefix.Ipv4.sin_addr, &dest->Prefix.Ipv4.sin_addr,
                     route->PrefixLength) == 0;
  } else if (route->Prefix.si_family == AF_INET6) {
    return prefixcmp(&route->Prefix.Ipv6.sin6_addr,
                     &dest->Prefix.Ipv6.sin6_addr, route->PrefixLength) == 0;
  } else {
    return false;
  }
}

// static
QHostAddress WindowsRouteMonitor::prefixToAddress(
    const IP_ADDRESS_PREFIX* dest) {
  if (dest->Prefix.si_family == AF_INET6) {
    return QHostAddress(dest->Prefix.Ipv6.sin6_addr.s6_addr);
  } else if (dest->Prefix.si_family == AF_INET) {
    quint32 addr = htonl(dest->Prefix.Ipv4.sin_addr.s_addr);
    return QHostAddress(addr);
  } else {
    return QHostAddress();
  }
}

bool WindowsRouteMonitor::isRouteExcluded(const IP_ADDRESS_PREFIX* dest) const {
  auto i = m_exclusionRoutes.constBegin();
  while (i != m_exclusionRoutes.constEnd()) {
    const MIB_IPFORWARD_ROW2* row = i.value();
    if (routeContainsDest(&row->DestinationPrefix, dest)) {
      return true;
    }
    i++;
  }
  return false;
}

void WindowsRouteMonitor::updateCapturedRoutes(int family) {
  if (!m_defaultRouteCapture) {
    return;
  }

  PMIB_IPFORWARD_TABLE2 table;
  DWORD error = GetIpForwardTable2(family, &table);
  if (error == NO_ERROR) {
    updateCapturedRoutes(family, table);
    FreeMibTable(table);
  }
}

void WindowsRouteMonitor::updateCapturedRoutes(int family, void* ptable) {
  PMIB_IPFORWARD_TABLE2 table = reinterpret_cast<PMIB_IPFORWARD_TABLE2>(ptable);
  if (!m_defaultRouteCapture) {
    return;
  }

  for (ULONG i = 0; i < table->NumEntries; i++) {
    MIB_IPFORWARD_ROW2* row = &table->Table[i];
    // Ignore routes into the VPN interface.
    if (row->InterfaceLuid.Value == m_luid) {
      continue;
    }
    // Ignore the default route
    if (row->DestinationPrefix.PrefixLength == 0) {
      continue;
    }
    // Ignore routes of our own creation.
    if (ownsExclusion(*row)) {
      continue;
    }
    // Ignore routes which should be excluded.
    if (isRouteExcluded(&row->DestinationPrefix)) {
      continue;
    }
    QHostAddress destination = prefixToAddress(&row->DestinationPrefix);
    if (destination.isLoopback() || destination.isBroadcast() ||
        destination.isLinkLocal() || destination.isMulticast()) {
      continue;
    }

    // If we get here, this route should be cloned.
    IPAddress prefix(destination, row->DestinationPrefix.PrefixLength);
    MIB_IPFORWARD_ROW2* data = m_clonedRoutes.value(prefix, nullptr);
    if (data != nullptr) {
      // Count the number of matching entries in the main table.
      data->Age++;
      continue;
    }
    logger.debug() << "Capturing route to" << prefix.toString();

    // Clone the route and direct it into the VPN tunnel.
    data = new MIB_IPFORWARD_ROW2;
    InitializeIpForwardEntry(data);
    data->InterfaceLuid.Value = m_luid;
    data->DestinationPrefix = row->DestinationPrefix;
    data->NextHop.si_family = data->DestinationPrefix.Prefix.si_family;

    // Set the rest of the flags for a static route.
    data->ValidLifetime = 0xffffffff;
    data->PreferredLifetime = 0xffffffff;
    data->Metric = 0;
    data->Protocol = MIB_IPPROTO_NETMGMT;
    data->Loopback = false;
    data->AutoconfigureAddress = false;
    data->Publish = false;
    data->Immortal = false;
    data->Age = 0;

    // Route this traffic into the VPN tunnel.
    DWORD result = CreateIpForwardEntry2(data);
    if (result != NO_ERROR) {
      logger.error() << "Failed to update route:" << result;
      delete data;
    } else {
      m_clonedRoutes.insert(prefix, data);
      data->Age++;
    }
  }

  // Finally scan for any routes which were removed from the table. We do this
  // by reusing the age field to count the number of matching entries in the
  // main table.
  auto i = m_clonedRoutes.begin();
  while (i != m_clonedRoutes.end()) {
    MIB_IPFORWARD_ROW2* data = i.value();
    if (data->Age > 0) {
      // Entry is in use, don't delete it.
      data->Age = 0;
      i++;
      continue;
    }
    if ((family != AF_UNSPEC) &&
        (data->DestinationPrefix.Prefix.si_family != family)) {
      // We are not processing updates to this address family.
      i++;
      continue;
    }

    logger.debug() << "Removing route capture for" << i.key().toString();

    // Otherwise, this route is no longer in use.
    DWORD result = data->InterfaceLuid.Value ? DeleteIpForwardEntry2(data) : NO_ERROR;
    if ((result != NO_ERROR) && (result != ERROR_NOT_FOUND)) {
      logger.error() << "Failed to delete route:" << result;
    }
    delete data;
    i = m_clonedRoutes.erase(i);
  }
}

bool WindowsRouteMonitor::addExclusionRoute(const IPAddress& prefix) {
  return addExclusionRoutes({prefix});
}

static MIB_IPFORWARD_ROW2* makeExclusionRoute(const IPAddress& prefix) {
  // Allocate and initialize the MIB routing table row.
  MIB_IPFORWARD_ROW2* data = new MIB_IPFORWARD_ROW2;
  InitializeIpForwardEntry(data);
  if (prefix.address().protocol() == QAbstractSocket::IPv6Protocol) {
    Q_IPV6ADDR buf = prefix.address().toIPv6Address();

    memcpy(&data->DestinationPrefix.Prefix.Ipv6.sin6_addr, &buf, sizeof(buf));
    data->DestinationPrefix.Prefix.Ipv6.sin6_family = AF_INET6;
    data->DestinationPrefix.PrefixLength = prefix.prefixLength();
  } else {
    quint32 buf = prefix.address().toIPv4Address();

    data->DestinationPrefix.Prefix.Ipv4.sin_addr.s_addr = htonl(buf);
    data->DestinationPrefix.Prefix.Ipv4.sin_family = AF_INET;
    data->DestinationPrefix.PrefixLength = prefix.prefixLength();
  }
  data->NextHop.si_family = data->DestinationPrefix.Prefix.si_family;

  // Set the rest of the flags for a static route.
  data->ValidLifetime = 0xffffffff;
  data->PreferredLifetime = 0xffffffff;
  data->Metric = EXCLUSION_ROUTE_METRIC;
  data->Protocol = MIB_IPPROTO_NETMGMT;
  data->Loopback = false;
  data->AutoconfigureAddress = false;
  data->Publish = false;
  data->Immortal = false;
  data->Age = 0;

  return data;
}

void WindowsRouteMonitor::filterRoutes(MIB_IPFORWARD_TABLE2* table, bool checkMissing) {
  QSet<IPAddress> present;
  ULONG kept = 0;
  for (ULONG i = 0; i < table->NumEntries; ++i) {
    const auto& row = table->Table[i];
    if (ownsExclusion(row)) {
      if (checkMissing) {
        const auto& dest = row.DestinationPrefix;
        present.insert(IPAddress(prefixToAddress(&dest), dest.PrefixLength));
      }
    } else if (row.InterfaceLuid.Value != m_luid) {
      table->Table[kept++] = row;
    }
  }
  table->NumEntries = kept;
  if (checkMissing) {
    for (auto it = m_exclusionRoutes.cbegin(); it != m_exclusionRoutes.cend(); ++it)
      if (!present.contains(it.key())) it.value()->InterfaceLuid.Value = 0;
  }
}

bool WindowsRouteMonitor::setSiteRoutes(const QList<IPAddress>& sites,
                                        const std::function<bool()>& cancelled) {
  MIB_IPFORWARD_TABLE2* table = nullptr;
  if (GetIpForwardTable2(AF_UNSPEC, &table) != NO_ERROR) return false;
  auto release = qScopeGuard([&] { FreeMibTable(table); });
  filterRoutes(table);
  if (!updateInterfaceMetrics(AF_UNSPEC)) return false;
  const auto previous = m_installedSites;
  const auto priorInternal = m_internalSites;
  if (!reconcileSites(sites, table, cancelled)) {
    if ((previous != m_installedSites || priorInternal != m_internalSites) && !reconcileSites(m_sites, table, {}))
      logger.error() << "Failed to restore previous site routes";
    return false;
  }
  m_sites = sites;
  updateCapturedRoutes(AF_UNSPEC, table);
  return true;
}

ULONG WindowsRouteMonitor::partitionRoutes(const MIB_IPFORWARD_TABLE2* table,
                                           QSet<IPAddress>& native,
                                           QSet<IPAddress>& internal) const {
  if (!m_sink) return 0;
  ULONG index = 0;
  ULONG best = ULONG_MAX;
  QList<IPAddress> reserved{m_peer};
  for (ULONG i = 0; i < table->NumEntries; ++i) {
    const auto& row = table->Table[i];
    const auto& dest = row.DestinationPrefix;
    if (dest.Prefix.si_family != AF_INET) continue;
    if (dest.PrefixLength) {
      reserved.append(IPAddress(prefixToAddress(&dest), dest.PrefixLength));
      continue;
    }
    const auto metric = m_interfaceMetricsIpv4.constFind(row.InterfaceLuid.Value);
    if (metric == m_interfaceMetricsIpv4.cend()) continue;
    const auto total = quint64(row.Metric) + metric.value();
    if (total < best) {
      best = ULONG(total);
      index = row.InterfaceIndex;
    }
  }
  for (auto it = native.begin(); it != native.end();) {
    if (it->type() != QAbstractSocket::IPv4Protocol || it->prefixLength() < 8 ||
        std::any_of(reserved.cbegin(), reserved.cend(), [&](const IPAddress& other) {
          return it->overlaps(other);
        })) {
      ++it;
    } else {
      internal.insert(*it);
      it = native.erase(it);
    }
  }
  return index;
}

bool WindowsRouteMonitor::reconcileSites(const QList<IPAddress>& sites,
                                         MIB_IPFORWARD_TABLE2* table,
                                         const std::function<bool()>& cancelled) {
  QSet<IPAddress> desired;
  QSet<quint32> levels[33];
  QSet<quint32> barriers[33];
  for (ULONG i = 0; i < table->NumEntries; ++i) {
    const auto& p = table->Table[i].DestinationPrefix;
    if (p.Prefix.si_family == AF_INET && p.PrefixLength <= 32)
      barriers[p.PrefixLength].insert(ntohl(p.Prefix.Ipv4.sin_addr.s_addr));
  }
  // Subtract individual VPN resolvers before aggregation and native fallback.
  const auto directSites = IPAddress::excludeAddresses(sites, m_resolvers);
  for (const auto& site : directSites) {
    const auto& addr = site.address();
    if (addr.isNull()) return false;
    if (addr.isLoopback() || addr.isBroadcast() || addr.isLinkLocal() || addr.isMulticast()) continue;
    const int bits = site.prefixLength();
    if (site.type() != QAbstractSocket::IPv4Protocol || bits < 8 || bits > 32 ||
        (addr.toIPv4Address() & ((1u << (32 - bits)) - 1u))) {
      desired.insert(site);
      continue;
    }
    levels[bits].insert(addr.toIPv4Address());
  }
  QSet<quint32> networks[33];
  for (int bits = 32; bits >= 8; --bits) {
    const quint32 step = 1u << (32 - bits);
    for (auto addr : levels[bits]) {
      const auto sibling = addr ^ step;
      const auto parent = addr & ~step;
      if (bits > 8 && !barriers[bits].contains(addr) && !barriers[bits].contains(sibling) &&
          !barriers[bits-1].contains(parent) && networks[bits].remove(sibling)) {
        levels[bits-1].insert(parent);
      } else {
        networks[bits].insert(addr);
      }
    }
  }
  for (int bits = 8; bits <= 32; ++bits) {
    for (auto addr : networks[bits]) {
      bool covered = false;
      for (int n = bits; n >= 8; --n) {
        const auto start = addr & (0xffffffffu << (32 - n));
        if (barriers[n].contains(start)) break;
        if (n < bits && networks[n].contains(start)) {
          covered = true;
          break;
        }
      }
      if (!covered) desired.insert(IPAddress(QHostAddress(addr), bits));
    }
  }
  QSet<IPAddress> internal;
  const ULONG index = partitionRoutes(table, desired, internal);
  const auto added = desired - m_installedSites;
  if (!installRoutes(added.values(), cancelled, table)) return false;
  m_installedSites.unite(added);
  if (m_sink && (m_internalSites != internal || index != m_egress)) {
    if (!m_sink(index, internal)) return false;
    m_internalSites = std::move(internal);
    m_egress = index;
    logger.debug() << "Internal routes" << m_internalSites.size() << "Windows routes" << desired.size();
  }
  QScopedValueRollback<bool> batch(m_batchRemoval, true);
  bool ok = true;
  for (const auto& stale : m_installedSites - desired) {
    if (deleteExclusionRoute(stale)) m_installedSites.remove(stale);
    else ok = false;
  }
  return ok;
}

bool WindowsRouteMonitor::addExclusionRoutes(
    const QList<IPAddress>& prefixes, const std::function<bool()>& cancelled) {
  return installRoutes(prefixes, cancelled, nullptr);
}

bool WindowsRouteMonitor::installRoutes(const QList<IPAddress>& prefixes,
                                        const std::function<bool()>& cancelled,
                                        MIB_IPFORWARD_TABLE2* snapshot) {
  if (prefixes.isEmpty()) return !cancelled || !cancelled();
  QElapsedTimer clock;
  clock.start();
  QList<IPAddress> pending;
  QHash<IPAddress, int> counts;
  for (const auto& prefix : prefixes) {
    const auto& addr = prefix.address();
    if (addr.isNull()) return false;
    if (addr.isLoopback() || addr.isBroadcast() || addr.isLinkLocal() ||
        addr.isMulticast()) continue;
    if (++counts[prefix] == 1 && !m_exclusionRoutes.contains(prefix))
      pending.append(prefix);
  }

  PMIB_IPFORWARD_TABLE2 table = snapshot;
  auto release = qScopeGuard([&] {
    if (table && !snapshot) FreeMibTable(table);
  });
  if (!snapshot && !pending.isEmpty()) {
    DWORD result = GetIpForwardTable2(AF_UNSPEC, &table);
    if (result != NO_ERROR || !updateInterfaceMetrics(AF_UNSPEC)) {
      logger.error() << "Exclusion snapshot failed" << result;
      return false;
    }
  }
  QList<IPAddress> added;
  auto rollback = qScopeGuard([&] {
    for (const auto& key : added) {
      auto* row = m_exclusionRoutes.take(key);
      if (row->InterfaceLuid.Value) {
        DWORD result = DeleteIpForwardEntry2(row);
        if (result != NO_ERROR && result != ERROR_NOT_FOUND) {
          logger.error() << "Exclusion rollback failed" << result;
          m_exclusionRoutes.insert(key, row);
          continue;
        }
      }
      delete row;
    }
  });
  auto interrupted = [&] {
    return QThread::currentThread()->isInterruptionRequested() ||
           (cancelled && cancelled());
  };
  for (const auto& prefix : pending) {
    if (interrupted()) return false;
    auto* row = makeExclusionRoute(prefix);
    if (!updateExclusionRoute(row, table)) {
      delete row;
      return false;
    }
    m_exclusionRoutes.insert(prefix, row);
    added.append(prefix);
  }
  if (interrupted()) return false;
  if (table && !snapshot) updateCapturedRoutes(AF_UNSPEC, table);
  for (auto it = counts.cbegin(); it != counts.cend(); ++it)
    m_references[it.key()] += it.value();
  rollback.dismiss();
  logger.debug() << "Exclusions installed" << pending.size()
                 << "snapshots" << (table ? 1 : 0) << "ms" << clock.elapsed();
  return true;
}

bool WindowsRouteMonitor::deleteExclusionRoute(const IPAddress& prefix) {
  auto ref = m_references.find(prefix);
  if (ref == m_references.end() || --ref.value() > 0) return true;
  m_references.erase(ref);
  MIB_IPFORWARD_ROW2* data = m_exclusionRoutes.take(prefix);
  if (data == nullptr) {
    return true;
  }

  DWORD result = data->InterfaceLuid.Value ? DeleteIpForwardEntry2(data) : NO_ERROR;
  if ((result != ERROR_NOT_FOUND) && (result != NO_ERROR)) {
    logger.error() << "Failed to delete exclusion route" << result;
    m_exclusionRoutes.insert(prefix, data);
    m_references.insert(prefix, 1);
    return false;
  }

  // Captured routes might have changed.
  if (!m_batchRemoval) updateCapturedRoutes(data->DestinationPrefix.Prefix.si_family);

  delete data;
  return true;
}

void WindowsRouteMonitor::flushRouteTable(
    QHash<IPAddress, MIB_IPFORWARD_ROW2*>& table) {
  for (auto i = table.begin(); i != table.end(); i++) {
    MIB_IPFORWARD_ROW2* data = i.value();
    DWORD result = data->InterfaceLuid.Value ? DeleteIpForwardEntry2(data) : NO_ERROR;
    if ((result != ERROR_NOT_FOUND) && (result != NO_ERROR)) {
      logger.error() << "Failed to delete route to"
                     << i.key().toString()
                     << "result:" << result;
    }
    delete data;
  }
  table.clear();
}

void WindowsRouteMonitor::setDetaultRouteCapture(bool enable) {
  m_defaultRouteCapture = enable;

  // Flush any captured routes when disabling the feature.
  if (!m_defaultRouteCapture) {
    flushRouteTable(m_clonedRoutes);
    return;
  }
}

void WindowsRouteMonitor::scheduleRefresh() {
  ++m_notifications;
  if (m_refreshPending) return;
  m_refreshPending = true;
  QTimer::singleShot(150, this, [this] {
    logger.debug() << "Batched route notifications" << m_notifications;
    m_notifications = 0;
    m_refreshPending = false;
    routeChanged();
  });
}

void WindowsRouteMonitor::routeChanged() {
  logger.debug() << "Routes changed";
  for (auto it = m_exclusionRoutes.begin(); it != m_exclusionRoutes.end();) {
    if (m_references.contains(it.key())) {
      ++it;
      continue;
    }
    DWORD error = DeleteIpForwardEntry2(it.value());
    if (error == NO_ERROR || error == ERROR_NOT_FOUND) {
      delete it.value();
      it = m_exclusionRoutes.erase(it);
    } else {
      ++it;
    }
  }

  PMIB_IPFORWARD_TABLE2 table;
  DWORD result = GetIpForwardTable2(AF_UNSPEC, &table);
  if (result != NO_ERROR) {
    logger.error() << "Failed to fetch routing table:" << result;
    return;
  }

  if (!updateInterfaceMetrics(AF_UNSPEC)) {
    FreeMibTable(table);
    return;
  }
  filterRoutes(table, true);
  if (!m_sites.isEmpty() && !reconcileSites(m_sites, table, {}))
    logger.error() << "Failed to reconcile site routes";
  updateCapturedRoutes(AF_UNSPEC, table);
  for (MIB_IPFORWARD_ROW2* data : m_exclusionRoutes) {
    updateExclusionRoute(data, table);
  }

  FreeMibTable(table);
}
