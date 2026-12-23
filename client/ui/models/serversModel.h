#ifndef SERVERSMODEL_H
#define SERVERSMODEL_H

#include <QAbstractListModel>
#include <QVector>
#ifdef Q_OS_WIN
    #include <QSet>
    #include "platforms/windows/serverLatency.h"
#endif

#include "core/utils/selfhosted/sshSession.h"
#include "core/models/serverDescription.h"

class ServersModel : public QAbstractListModel
{
    Q_OBJECT
public:
    enum Roles {
        NameRole = Qt::UserRole + 1,
        ServerDescriptionRole,
        HostNameRole,
        ServerIdRole,

        CredentialsLoginRole,

        IsDefaultRole,

        HasWriteAccessRole,

        DefaultContainerRole,

        HasInstalledContainers,

        IsServerFromGatewayApiRole,
        IsSubscriptionExpiredRole,
        IsSubscriptionExpiringSoonRole,
#ifdef Q_OS_WIN
        LatencyRole,
#endif
    };

    ServersModel(QObject *parent = nullptr);

    int rowCount(const QModelIndex &parent = QModelIndex()) const override;
    QVariant data(const QModelIndex &index, int role = Qt::DisplayRole) const override;
    QVariant data(const int index, int role = Qt::DisplayRole) const;

public slots:
    void updateModel(const QVector<amnezia::ServerDescription> &descriptions,
                     const QString &defaultServerId);
    void setDefaultServerId(const QString &serverId);
#ifdef Q_OS_WIN
    void setPingView(QObject *view, bool active, bool connected, bool permitted, bool force);
#endif

protected:
    QHash<int, QByteArray> roleNames() const override;

private:
    ServerCredentials serverCredentials(int index) const;

    QVector<amnezia::ServerDescription> m_descriptions;

    QString m_defaultServerId;
#ifdef Q_OS_WIN
    void refreshLatency(bool force);
    ServerLatency m_latency;
    QSet<QObject *> m_pingViews;
    QHash<QString, QList<int>> m_latencyRows;
    bool m_connected = false;
    bool m_permitted = false;
#endif
};

#endif // SERVERSMODEL_H
