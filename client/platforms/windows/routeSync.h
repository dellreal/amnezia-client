#pragma once

#include <QChronoTimer>
#include <QFileSystemWatcher>
#include <QSettings>
#include <QTimer>
#include <QUrl>
#include <QVariantMap>

class SecureAppSettingsRepository;

class RouteSync : public QObject
{
    Q_OBJECT
    Q_PROPERTY(QVariantMap options READ options NOTIFY changed)
    Q_PROPERTY(bool busy READ busy NOTIFY changed)
    Q_PROPERTY(QString importStatus READ importStatus NOTIFY changed)

public:
    struct Lists
    {
        QVariantMap sites;
        QByteArray digest;
        QByteArray legacyDigest;
    };

    explicit RouteSync(const QString &stateDir, SecureAppSettingsRepository *repository, QObject *parent = nullptr);
    QVariantMap options() const;
    bool busy() const
    {
        return m_busy || m_importing;
    }
    QString importStatus() const
    {
        return m_importStatus;
    }
    Q_INVOKABLE void configure(bool enabled, const QUrl &folder, int interval, bool lib4u, bool w1zardz);
    Q_INVOKABLE void updateNow();
    Q_INVOKABLE void importNow();
    void start();
    static bool awaitingFirstDownload(const QString &folder);
    static Lists prepareImport(const QString &folder, const QVariantMap &manual);
    static Lists readLists(const QString &folder);
    void imported(const QByteArray &digest, bool manual);

signals:
    void changed();
    void folderChanged(const QString &path);
    void importRequested();
    void completed(bool success);
    void importCompleted(bool success);

private:
    static Lists parseLists(const QByteArray &github, const QByteArray &mine);
    void refresh(bool manual);
    void schedule();
    void checkFiles();
    QSettings m_settings;
    QChronoTimer m_timer;
    QFileSystemWatcher m_watcher;
    QTimer m_debounce;
    bool m_busy = false;
    bool m_importing = false;
    SecureAppSettingsRepository *m_repository;
    QString m_importStatus;
    quint64 m_revision = 0;
};
