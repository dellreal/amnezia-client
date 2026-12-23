#include "serversModel.h"

#include "core/models/serverDescription.h"

#include <QHash>
#ifdef Q_OS_WIN
    #include "core/utils/ipcClient.h"
#endif
#include <QSet>
#include <QJsonDocument>

#include "core/utils/serverConfigUtils.h"
#include "core/utils/constants/apiKeys.h"
#include "core/utils/constants/apiConstants.h"
#include "core/utils/selfhosted/sshSession.h"
#include "core/utils/networkUtilities.h"

#if defined(Q_OS_IOS) || defined(MACOS_NE)
    #include "core/utils/swiftBridge.h"
#endif

#include "core/utils/api/apiUtils.h"

using namespace amnezia;

namespace {
int rowForServerId(const QVector<ServerDescription> &descriptions, const QString &serverId)
{
    if (serverId.isEmpty()) {
        return -1;
    }

    for (int i = 0; i < descriptions.size(); ++i) {
        if (descriptions.at(i).serverId == serverId) {
            return i;
        }
    }

    return -1;
}
} // namespace

ServersModel::ServersModel(QObject *parent) : QAbstractListModel(parent)
{
#ifdef Q_OS_WIN
    connect(&m_latency, &ServerLatency::changed, this, [this](const QString &host) {
        const auto rows = m_latencyRows.value(host);
        for (int row : rows)
            emit dataChanged(index(row), index(row), {LatencyRole});
    });
    connect(&IpcClient::Instance(), &IpcClient::networkChanged, &m_latency, &ServerLatency::networkChanged);
    connect(&m_latency, &ServerLatency::networkChanged, this, [this] {
        m_latency.invalidate();
        if (!m_pingViews.isEmpty()) refreshLatency(false);
    });
#endif
}

#ifdef Q_OS_WIN
void ServersModel::setPingView(QObject *view, bool active, bool connected, bool permitted, bool force)
{
    if (!active) {
        m_pingViews.remove(view);
        if (m_pingViews.isEmpty()) m_latency.cancel();
        return;
    }
    const bool refresh = force || m_pingViews.isEmpty() || connected != m_connected || permitted != m_permitted;
    m_pingViews.insert(view);
    if (!permitted || connected != m_connected) m_latency.invalidate();
    m_connected = connected;
    m_permitted = permitted;
    if (refresh) refreshLatency(force);
}

void ServersModel::refreshLatency(bool force)
{
    if (m_permitted)
        m_latency.start(m_latencyRows.keys(), m_connected, force);
    else
        m_latency.cancel();
    if (rowCount()) emit dataChanged(index(0), index(rowCount() - 1), {LatencyRole});
}
#endif

int ServersModel::rowCount(const QModelIndex &parent) const
{
    Q_UNUSED(parent);
    return static_cast<int>(m_descriptions.size());
}

QVariant ServersModel::data(const QModelIndex &index, int role) const
{
    if (!index.isValid() || index.row() < 0 || index.row() >= static_cast<int>(m_descriptions.size())) {
        return QVariant();
    }

    const ServerDescription &row = m_descriptions.at(index.row());
    const int configVersion = row.configVersion;

    switch (role) {
#ifdef Q_OS_WIN
    case LatencyRole:
        return m_latency.value(row.latencyHost);
#endif
    case NameRole:
        return row.serverName;
    case ServerDescriptionRole:
        return configVersion ? row.baseDescription : (row.baseDescription + row.hostName);
    case HostNameRole:
        return row.hostName;
    case ServerIdRole:
        return row.serverId;
    case CredentialsLoginRole:
        return serverCredentials(index.row()).userName;
    case IsDefaultRole:
        return row.serverId == m_defaultServerId;
    case HasWriteAccessRole:
        return row.hasWriteAccess;
    case DefaultContainerRole:
        return QVariant::fromValue(row.defaultContainer);
    case HasInstalledContainers:
        return row.hasInstalledVpnContainers;
    case IsServerFromGatewayApiRole:
        return row.isServerFromGatewayApi;
    case IsSubscriptionExpiredRole:
        return row.isSubscriptionExpired;
    case IsSubscriptionExpiringSoonRole:
        return row.isSubscriptionExpiringSoon;
    }

    return QVariant();
}

QVariant ServersModel::data(const int index, int role) const
{
    QModelIndex modelIndex = this->index(index);
    return data(modelIndex, role);
}

void ServersModel::updateModel(const QVector<ServerDescription> &descriptions,
                               const QString &defaultServerId)
{
    beginResetModel();
    m_descriptions = descriptions;
#ifdef Q_OS_WIN
    m_latencyRows.clear();
    for (int row = 0; row < rowCount(); ++row) {
        const auto &item = m_descriptions.at(row);
        if (!item.serverId.isEmpty() && !item.latencyHost.isEmpty())
            m_latencyRows[item.latencyHost].append(row);
    }
    m_latency.cancel();
#endif
    m_defaultServerId = defaultServerId;
    endResetModel();
#ifdef Q_OS_WIN
    if (!m_pingViews.isEmpty()) refreshLatency(false);
#endif
}

void ServersModel::setDefaultServerId(const QString &serverId)
{
    if (m_defaultServerId == serverId) {
        return;
    }

    const int oldIndex = rowForServerId(m_descriptions, m_defaultServerId);
    const int newIndex = rowForServerId(m_descriptions, serverId);
    m_defaultServerId = serverId;

    const QVector<int> roles = { IsDefaultRole };
    if (oldIndex >= 0 && oldIndex < m_descriptions.size()) {
        emit dataChanged(this->index(oldIndex), this->index(oldIndex), roles);
    }
    if (newIndex >= 0 && newIndex < m_descriptions.size()) {
        emit dataChanged(this->index(newIndex), this->index(newIndex), roles);
    }
}

QHash<int, QByteArray> ServersModel::roleNames() const
{
    QHash<int, QByteArray> roles;

#ifdef Q_OS_WIN
    roles[LatencyRole] = "serverPing";
#endif
    roles[NameRole] = "name";
    roles[ServerDescriptionRole] = "serverDescription";

    roles[HostNameRole] = "hostName";
    roles[ServerIdRole] = "serverId";

    roles[CredentialsLoginRole] = "credentialsLogin";

    roles[IsDefaultRole] = "isDefault";
    roles[HasWriteAccessRole] = "hasWriteAccess";

    roles[DefaultContainerRole] = "defaultContainer";
    roles[HasInstalledContainers] = "hasInstalledContainers";

    roles[IsServerFromGatewayApiRole] = "isServerFromGatewayApi";
    roles[IsSubscriptionExpiredRole] = "isSubscriptionExpired";
    roles[IsSubscriptionExpiringSoonRole] = "isSubscriptionExpiringSoon";

    return roles;
}

ServerCredentials ServersModel::serverCredentials(int index) const
{
    if (index < 0 || index >= m_descriptions.size()) {
        return ServerCredentials();
    }
    return m_descriptions.at(index).selfHostedSshCredentials;
}

