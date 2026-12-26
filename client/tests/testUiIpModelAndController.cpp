#include <QDebug>
#ifdef Q_OS_WIN
    #include "platforms/windows/routeSync.h"
    #include "ui/models/containerProps.h"
    #include "ui/utils/pageEnum.h"
    #include <QQmlComponent>
    #include <QQmlContext>
    #include <QQmlEngine>
    #include <QJsonArray>
#endif
#include <QFile>
#include <QJsonDocument>
#include <QJsonObject>
#include <QProcessEnvironment>
#include <QScopeGuard>
#include <QSignalSpy>
#include <QTemporaryDir>
#include <QUuid>
#include <QTest>

#include "utils/testCoreController.h"
#include "core/models/serverDescription.h"
#include "secureQSettings.h"
#include "vpnConnection.h"

using namespace amnezia;

class TestUiIpModelAndController : public QObject
{
    Q_OBJECT

private:
    TestCoreController *m_coreController;
    SecureQSettings *m_settings;

    QString normalizeHostname(const QString &hostname) const
    {
        QString normalized = hostname;
        normalized.replace("https://", "");
        normalized.replace("http://", "");
        normalized.replace("ftp://", "");
        normalized = normalized.split("/", Qt::SkipEmptyParts).first();
        return normalized;
    }

private slots:
    void initTestCase()
    {
        QString testOrg = "AmneziaVPN-Test-" + QUuid::createUuid().toString();
        m_settings = new SecureQSettings(testOrg, "amnezia-client", nullptr, false);

        auto vpnConnection = QSharedPointer<VpnConnection>::create(nullptr, nullptr);

        m_coreController = new TestCoreController(vpnConnection, m_settings, nullptr, this);
    }

    void cleanupTestCase()
    {
        m_settings->clearSettings();
        delete m_coreController;
        delete m_settings;
    }

    void init()
    {
        m_settings->clearSettings();
#ifdef Q_OS_WIN
        m_coreController->m_ipSplitTunnelingController->setRouteMode(RouteMode::VpnOnlyForwardSites);
#endif
        if (m_coreController->m_serversModel) {
            m_coreController->m_serversModel->updateModel(QVector<ServerDescription>(), QString{});
        }
    }

#ifdef Q_OS_WIN
    void defaultListFolder()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        auto *repo = m_coreController->m_appSettingsRepository;
        RouteSync sync(temp.path(), repo);
        const auto expected = QDir(qEnvironmentVariable("APPDATA")).filePath("AmneziaVPN.ORG/AmneziaVPN/lists");
        QCOMPARE(sync.options()["folder"].toUrl().toLocalFile(), expected);
        sync.configure(false, QUrl::fromLocalFile(temp.path()), 1, true, true);
        RouteSync reopened(temp.path(), repo);
        QCOMPARE(reopened.options()["folder"].toUrl().toLocalFile(), temp.path());
    }

    void routeSyncSettings()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        QSettings view(temp.filePath("routes.ini"), QSettings::IniFormat);
        view.setValue("enabled", false);
        view.setValue("last", "23.12.2026 14:00");
        view.setValue("imported", "23.12.2026 14:05");
        view.setValue("count", 100);
        view.setValue("added", 7);
        view.setValue("removed", 4);
        view.setValue("interval", 3);
        view.setValue("days", true);
        view.setValue("folder", temp.path());
        view.sync();
        RouteSync sync(temp.path(), m_coreController->m_appSettingsRepository);
        sync.start();
        PageLoader::declareQmlPageEnum();
        qmlRegisterType<ContainerProps>("ContainerProps", 1, 0, "ContainerProps");
        QQmlEngine engine;
        const QString root =
                QFileInfo(QFINDTESTDATA("../ui/qml/Pages2/PageSettingsSplitTunneling.qml")).dir().absoluteFilePath("..");
        QVERIFY(!root.isEmpty());
        engine.addImportPath(root + "/Modules");
        auto *context = engine.rootContext();
        context->setContextProperty("LanguageUiController", m_coreController->findChild<LanguageUiController *>());
        context->setContextProperty("PageController", m_coreController->pageController());
        context->setContextProperty("RouteSyncController", &sync);
        context->setContextProperty("IpSplitTunnelingController", m_coreController->m_ipSplitTunnelingUiController);
        context->setContextProperty("IpSplitTunnelingModel", m_coreController->m_ipSplitTunnelingModel);
        context->setContextProperty("ServersUiController", m_coreController->m_serversUiController);
        context->setContextProperty("ConnectionController", m_coreController->m_connectionUiController);
        m_coreController->m_ipSplitTunnelingUiController->setRouteMode(2);
        QQmlComponent component(&engine, QUrl::fromLocalFile(root + "/Pages2/PageSettingsSplitTunneling.qml"));
        QVERIFY2(component.isReady(), qPrintable(component.errorString()));
        QScopedPointer<QObject> page(component.createWithInitialProperties({ { "width", 420 }, { "height", 770 } }));
        QVERIFY2(page, qPrintable(component.errorString()));
        QTest::qWait(30);
        QVERIFY(!page->findChild<QObject *>("updateHours"));
        auto *status = page->findChild<QObject *>("importStatus");
        auto *stamp = page->findChild<QObject *>("lastImport");
        auto *count = page->findChild<QObject *>("totalExclusions");
        QVERIFY(status && stamp && count);
        QVERIFY(count->property("text").toString().contains("Total exclusions"));
        QTRY_COMPARE(status->property("text").toString(), QString("Error"));
        QVERIFY(stamp->property("text").toString().contains("14:05"));
        QFile shared(temp.filePath("amnezia.json"));
        QFile mine(temp.filePath("amnezia_my.json"));
        QVERIFY(shared.open(QIODevice::WriteOnly));
        shared.write(R"([{"hostname":"203.0.113.0/24"}])");
        shared.close();
        QVERIFY(mine.open(QIODevice::WriteOnly));
        mine.write("[]");
        mine.close();
        QTRY_COMPARE(status->property("text").toString(), QString("Import required"));
        const auto lists = RouteSync::readLists(temp.path());
        QVERIFY(m_coreController->m_appSettingsRepository->importDirectSites(lists.sites));
        sync.imported(lists.legacyDigest, false);
        QTRY_COMPARE(status->property("text").toString(), QString("Up to date"));
        QVERIFY(count->property("text").toString().contains("1"));
        view.sync();
        QCOMPARE(view.value("digest").toByteArray(), lists.digest);
        m_coreController->m_appSettingsRepository->removeVpnSite(RouteMode::VpnAllExceptSites, "203.0.113.0/24");
        QTRY_COMPARE(status->property("text").toString(), QString("Import required"));
        QSignalSpy requests(&sync, &RouteSync::importRequested);
        auto *button = page->findChild<QObject *>("importLists");
        QVERIFY(button);
        QVERIFY(button->property("enabled").toBool());
        QVERIFY(QMetaObject::invokeMethod(button, "clicked"));
        QCOMPARE(requests.size(), 1);
        sync.imported({ }, true);
        context->setContextProperty("NewsModel", m_coreController->m_newsModel);
        context->setContextProperty("ApiNewsController", m_coreController->m_apiNewsUiController);
        context->setContextProperty("SettingsController", m_coreController->m_settingsUiController);
        for (const auto &name : { "PageSettings", "PageSettingsRouteSync" }) {
            QQmlComponent panel(&engine, QUrl::fromLocalFile(root + "/Pages2/" + name + ".qml"));
            QVERIFY2(panel.isReady(), qPrintable(panel.errorString()));
            QScopedPointer<QObject> settings(panel.createWithInitialProperties({ { "width", 420 }, { "height", 770 } }));
            QVERIFY2(settings, qPrintable(panel.errorString()));
            if (QString(name) == "PageSettingsRouteSync") {
                QVERIFY(settings->findChild<QObject *>("updateHours"));
                QVERIFY(!settings->findChild<QObject *>("updatePeriod"));
                QVERIFY(!settings->findChild<QObject *>("lastImport"));
                auto *summary = settings->findChild<QObject *>("routeSummary");
                QVERIFY(summary);
                const auto text = summary->property("text").toString();
                QVERIFY(text.contains("100") && text.contains("+7") && text.contains(QChar(0x2212) + QString("4")));
                QVERIFY(!text.contains("14:05"));
                view.setValue("added", 0);
                view.setValue("removed", 0);
                view.sync();
                sync.configure(false, QUrl::fromLocalFile(temp.path()), 72, true, true);
                QTRY_VERIFY(summary->property("text").toString().contains("No changes"));
                view.setValue("added", -1);
                view.setValue("removed", -1);
                view.sync();
                sync.configure(false, QUrl::fromLocalFile(temp.path()), 72, true, true);
                QTRY_COMPARE(summary->property("text").toString(), QString("Routes 100"));
            }
            QTest::qWait(30);
        }
        QCOMPARE(sync.options()["interval"].toInt(), 72);
        sync.configure(false, QUrl::fromLocalFile(temp.path()), 100, true, true);
        QCOMPARE(sync.options()["interval"].toInt(), 100);
        QVERIFY(!sync.options().contains("days"));
    }

    void routeSync()
    {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const QString folder = temp.filePath("sync");
        QVERIFY(QDir().mkpath(folder));
        const QString state = temp.filePath("state");
        RouteSync sync(state, m_coreController->m_appSettingsRepository);
        const auto url = QUrl::fromLocalFile(folder);
        QSignalSpy finished(&sync, &RouteSync::completed);
        QSignalSpy imports(&sync, &RouteSync::importCompleted);
        sync.configure(true, url, 3, false, false);
        QVERIFY(!sync.options()["enabled"].toBool());
        QCOMPARE(finished.count(), 1);
        auto *repo = m_coreController->m_appSettingsRepository;
        auto *controller = m_coreController->m_ipSplitTunnelingController;
        controller->setRouteMode(RouteMode::VpnAllExceptSites);
        controller->toggleSplitTunneling(true);
        controller->addSite("198.51.100.34");
        VpnConnection vpn(m_coreController->m_serversRepository, repo);
        connect(&sync, &RouteSync::folderChanged, &vpn, &VpnConnection::setRouteFolder);
        connect(&sync, &RouteSync::importRequested, &vpn, &VpnConnection::importRoutes);
        connect(&vpn, &VpnConnection::routesImported, &sync, &RouteSync::imported);
        sync.configure(false, url, 100, true, true);
        const auto read = [](const QString &path) {
            QFile input(path);
            return input.open(QIODevice::ReadOnly) ? input.readAll() : QByteArray();
        };
        const auto save = [](const QString &path, const QByteArray &bytes) {
            QFile file(path);
            QVERIFY(file.open(QIODevice::WriteOnly | QIODevice::Truncate));
            QCOMPARE(file.write(bytes), bytes.size());
        };
        const auto personal = folder + "/amnezia_my.json";
        const auto shared = folder + "/amnezia.json";
        save(shared, R"([{"hostname":"203.0.113.0/24","ip":""}])");
        QVERIFY(!RouteSync::readLists(folder).digest.isEmpty());
        QVERIFY(!QFileInfo::exists(personal));
        sync.importNow();
        QVERIFY(imports.last().first().toBool());
        QCOMPARE(controller->getCurrentSites().size(), 2);
        const auto first = read(personal);
        const auto saved = QJsonDocument::fromJson(first).array();
        QCOMPARE(saved.size(), 1);
        QCOMPARE(saved.first().toObject()["hostname"].toString(), QString("198.51.100.34"));
        sync.importNow();
        QCOMPARE(read(personal), first);
        QTRY_COMPARE(sync.importStatus(), QString("current"));
        QVERIFY(repo->addVpnSite(RouteMode::VpnAllExceptSites, "manual.test", {"192.0.2.8", "192.0.2.9"}));
        QTRY_COMPARE(sync.importStatus(), QString("pending"));
        sync.importNow();
        QVERIFY(imports.last().first().toBool());
        const auto updated = QJsonDocument::fromJson(read(personal)).array();
        QCOMPARE(updated.size(), 2);
        QCOMPARE(updated.last().toObject()["ips"].toArray().size(), 2);
        auto rows =
                QJsonDocument::fromJson(
                        R"([{"hostname":"192.0.2.1","ip":""},{"hostname":"example.invalid","ip":"192.0.2.2","ips":["192.0.2.2","192.0.2.3"]}])")
                        .array();
        const auto input = qEnvironmentVariable("DELLREAL_TEST_PERSONAL");
        if (!input.isEmpty()) {
            const auto extra = QJsonDocument::fromJson(read(input)).array();
            QVERIFY(!extra.isEmpty());
            for (const auto &row : extra)
                rows.append(row);
        }
        rows.append(saved.first());
        const auto mine = QJsonDocument(rows).toJson();
        save(personal, mine);
        QTRY_COMPARE(sync.importStatus(), QString("pending"));
        sync.importNow();
        QVERIFY(imports.last().first().toBool());
        QCOMPARE(vpn.connectionState(), Vpn::Disconnected);
        QTRY_COMPARE(sync.importStatus(), QString("current"));
        const auto stamp = sync.options()["imported"].toString();
        QVERIFY(!stamp.isEmpty());
        const auto digest = RouteSync::readLists(folder).digest;
        save(personal, QJsonDocument(rows).toJson(QJsonDocument::Compact));
        QCOMPARE(RouteSync::readLists(folder).digest, digest);
        save(personal, mine);
        auto current = repo->vpnSites(RouteMode::VpnAllExceptSites);
        QVERIFY(current.contains("198.51.100.34"));
        QVERIFY(!current.contains("manual.test"));
        QVERIFY(current.contains("203.0.113.0/24"));
        QCOMPARE(current.value("example.invalid").toStringList().size(), 2);
        QCOMPARE(m_coreController->m_ipSplitTunnelingModel->rowCount(), current.size());
        save(personal, "invalid");
        QTRY_COMPARE(sync.importStatus(), QString("invalid"));
        sync.importNow();
        QCOMPARE(read(personal), QByteArray("invalid"));
        QCOMPARE(sync.options()["imported"].toString(), stamp);
        QVERIFY(!imports.last().first().toBool());
        QVERIFY(repo->vpnSites(RouteMode::VpnAllExceptSites) == current);
        save(personal, "[]");
        sync.importNow();
        QVERIFY(imports.last().first().toBool());
        QVERIFY(!repo->vpnSites(RouteMode::VpnAllExceptSites).contains("example.invalid"));
        save(personal, mine);
        QTRY_COMPARE(sync.importStatus(), QString("pending"));
        sync.importNow();
        current = repo->vpnSites(RouteMode::VpnAllExceptSites);
        QVERIFY(current.contains("example.invalid"));
        if (!qEnvironmentVariableIsSet("DELLREAL_TEST_FEEDS"))
            return;
        sync.configure(true, url, 72, true, true);
        QTRY_VERIFY_WITH_TIMEOUT(!sync.busy(), 180000);
        QVERIFY(finished.last().first().toBool());
        QTRY_COMPARE(sync.importStatus(), QString("pending"));
        QCOMPARE(sync.options()["added"].toInt(), -1);
        QCOMPARE(sync.options()["removed"].toInt(), -1);
        QVERIFY(repo->vpnSites(RouteMode::VpnAllExceptSites) == current);
        QCOMPARE(QDir(folder).entryList(QDir::AllEntries | QDir::NoDotAndDotDot).size(), 2);
        QVERIFY(read(personal) == mine);
        const auto consolidated = read(shared);
        QVERIFY(!consolidated.contains("example.invalid"));
        QVERIFY(!consolidated.contains("\"192.0.2.1\""));
        QVERIFY(QJsonDocument::fromJson(consolidated).array().size() > 5000);
        sync.importNow();
        QVERIFY(imports.last().first().toBool());
        current = repo->vpnSites(RouteMode::VpnAllExceptSites);
        QVERIFY(!current.contains("203.0.113.0/24"));
        QVERIFY(current.contains("192.0.2.1"));
        QVERIFY(current.contains("198.51.100.34"));
        QVERIFY(current.size() > 5000);
        QCOMPARE(m_coreController->m_ipSplitTunnelingModel->rowCount(), current.size());
        const auto exported = QJsonDocument::fromJson(controller->exportSitesToJson()).array();
        QCOMPARE(exported.size(), current.size());
        for (const auto &row : exported)
            QVERIFY(current.contains(row.toObject()["hostname"].toString()));
        qInfo() << "Imported and exported" << exported.size();
        QTRY_COMPARE(sync.importStatus(), QString("current"));
        auto modified = QJsonDocument::fromJson(consolidated).array();
        modified.replace(0, QJsonObject { { "hostname", "203.0.113.0/24" } });
        save(shared, QJsonDocument(modified).toJson(QJsonDocument::Compact));
        QTRY_COMPARE(sync.importStatus(), QString("pending"));
        sync.updateNow();
        QTRY_VERIFY_WITH_TIMEOUT(!sync.busy(), 180000);
        QVERIFY(finished.last().first().toBool());
        QCOMPARE(sync.options()["added"].toInt(), 1);
        QCOMPARE(sync.options()["removed"].toInt(), 1);
        QVERIFY(read(shared) == consolidated);
        QTRY_COMPARE(sync.importStatus(), QString("current"));
        sync.updateNow();
        QTRY_VERIFY_WITH_TIMEOUT(!sync.busy(), 180000);
        QVERIFY(finished.last().first().toBool());
        QCOMPARE(sync.options()["added"].toInt(), 0);
        QCOMPARE(sync.options()["removed"].toInt(), 0);
        QCOMPARE(sync.options()["count"].toInt(), modified.size());
        RouteSync reopened(state, repo);
        QCOMPARE(reopened.options()["added"].toInt(), 0);
        QCOMPARE(reopened.options()["removed"].toInt(), 0);
        QCOMPARE(reopened.options()["imported"], sync.options()["imported"]);
        qInfo() << "Verified replacement +1 -1, unchanged +0 -0";
        QVERIFY(controller->addSite("198.51.100.33"));
        QVERIFY(controller->removeSite("198.51.100.33"));
        QVERIFY(read(personal) == mine);
        if (qEnvironmentVariableIsSet("DELLREAL_TEST_EXPORT")) {
            QDir exportDir(qEnvironmentVariable("DELLREAL_TEST_EXPORT"));
            for (const auto &file : { "amnezia-ip.json", "amnezia-ru-direct-ip.json" })
                QVERIFY(QFile::copy(state + "/" + file, exportDir.filePath(file)));
            QVERIFY(QFile::copy(shared, exportDir.filePath("amnezia.json")));
        }
    }

    void liveRouteRefresh()
    {
        if (!qEnvironmentVariableIsSet("AMNEZIA_OFFLINE_TEST"))
            QSKIP("Requires offline IPC");
        class Protocol : public VpnProtocol
        {
        public:
            Protocol() : VpnProtocol({}) {}
            ErrorCode start() override { setConnectionState(Vpn::Connected); return ErrorCode::NoError; }
            void stop() override { setConnectionState(Vpn::Disconnected); }
            void refreshSites(const QJsonObject &config, bool probe, std::function<void(bool)> done) override
            {
                ++requests;
                sites = config["splitTunnelSites"].toArray();
                probing = probe;
                reply = std::move(done);
            }
            int requests = 0;
            bool probing = false;
            QJsonArray sites;
            std::function<void(bool)> reply;
        };
        class Connection : public VpnConnection
        {
        public:
            using VpnConnection::VpnConnection;
            Protocol *active = nullptr;
            int starts = 0;
            VpnProtocol *makeProtocol(DockerContainer, const QJsonObject &) override
            {
                ++starts;
                return active = new Protocol;
            }
        };
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        auto save = [&](const QString &name, QByteArray data) {
            QFile file(dir.filePath(name));
            QVERIFY(file.open(QIODevice::WriteOnly | QIODevice::Truncate));
            QCOMPARE(file.write(data), data.size());
        };
        save("amnezia.json", R"([{"hostname":"192.0.2.1"}])");

        auto *repo = m_coreController->m_appSettingsRepository;
        repo->setRouteMode(RouteMode::VpnAllExceptSites);
        repo->setSitesSplitTunnelingEnabled(true);
        Connection vpn(m_coreController->m_serversRepository, repo);
        vpn.setRouteFolder(dir.path());
        vpn.connectToVpn("test", DockerContainer::Awg, {{"hostName", "127.0.0.1"}});
        QFile personal(dir.filePath("amnezia_my.json"));
        QVERIFY(personal.open(QIODevice::ReadOnly));
        QCOMPARE(QJsonDocument::fromJson(personal.readAll()), QJsonDocument(QJsonArray()));
        personal.close();
        QSignalSpy imported(&vpn, &VpnConnection::routesImported);
        vpn.reconnectToVpn();
        vpn.reconnectToVpn();
        QCOMPARE(vpn.active->requests, 1);
        QVERIFY(vpn.active->probing);
        vpn.active->reply(true);
        QCOMPARE(vpn.starts, 1);
        QCOMPARE(vpn.connectionState(), Vpn::Connected);
        save("amnezia_my.json", R"([{"hostname":"example.test","ips":["198.51.100.1"]}])");
        vpn.importRoutes();
        QCOMPARE(vpn.active->requests, 2);
        QVERIFY(!vpn.active->probing);
        QVERIFY(vpn.active->sites.contains("198.51.100.1"));
        vpn.active->reply(true);
        QCOMPARE(imported.size(), 2);
        QCOMPARE(vpn.starts, 1);
        vpn.reconnectToVpn();
        auto fail = vpn.active->reply;
        fail(false);
        QTRY_COMPARE(vpn.starts, 2);
        vpn.importRoutes();
        auto stale = vpn.active->reply;
        imported.clear();
        vpn.disconnectFromVpn();
        stale(false);
        QCOMPARE(vpn.starts, 2);
        QCOMPARE(imported.size(), 1);
        QVERIFY(imported.first().first().toByteArray().isEmpty());
    }

    void tunnelRecovery()
    {
        if (!qEnvironmentVariableIsSet("AMNEZIA_OFFLINE_TEST"))
            QSKIP("Requires offline IPC");
        class Protocol : public VpnProtocol
        {
        public:
            explicit Protocol(Vpn::ConnectionState result) : VpnProtocol({ }), result(result) { }
            ErrorCode start() override
            {
                if (result != Vpn::Unknown)
                    setConnectionState(result);
                return ErrorCode::NoError;
            }
            void stop() override { setConnectionState(Vpn::Disconnected); }
            Vpn::ConnectionState result;
        };
        class Connection : public VpnConnection
        {
        public:
            using VpnConnection::VpnConnection;
            QList<Vpn::ConnectionState> results;
            int starts = 0;
            VpnProtocol *makeProtocol(DockerContainer, const QJsonObject &) override
            {
                ++starts;
                return new Protocol(results.isEmpty() ? Vpn::Disconnected : results.takeFirst());
            }
        };
        Connection vpn(m_coreController->m_serversRepository, m_coreController->m_appSettingsRepository);
        const QJsonObject config { { "hostName", "127.0.0.1" } };
        vpn.results = { Vpn::Connected, Vpn::Disconnected, Vpn::Connected };
        vpn.connectToVpn("test", DockerContainer::Awg, config);
        QCOMPARE(vpn.connectionState(), Vpn::Connected);
        vpn.reconnectToVpn();
        vpn.reconnectToVpn();
        QTRY_COMPARE_WITH_TIMEOUT(vpn.starts, 3, 5000);
        QCOMPARE(vpn.connectionState(), Vpn::Connected);

        QTemporaryDir folder;
        QVERIFY(folder.isValid());
        for (const auto &name : { "amnezia.json", "amnezia_my.json" }) {
            QFile file(folder.filePath(name));
            QVERIFY(file.open(QIODevice::WriteOnly));
            QVERIFY(file.write(R"([{"hostname":"192.0.2.1"}])") > 0);
        }
        auto *repo = m_coreController->m_appSettingsRepository;
        repo->setRouteMode(RouteMode::VpnAllExceptSites);
        repo->setSitesSplitTunnelingEnabled(true);
        vpn.setRouteFolder(folder.path());
        QSignalSpy imports(&vpn, &VpnConnection::routesImported);
        vpn.reconnectToVpn();
        QTRY_COMPARE_WITH_TIMEOUT(vpn.connectionState(), Vpn::Error, 10000);
        QCOMPARE(imports.count(), 1);
        QVERIFY(!imports.first().first().toByteArray().isEmpty());
        QCOMPARE(vpn.starts, 6);
        QCOMPARE(vpn.lastError(), ErrorCode::AmneziaServiceConnectionFailed);

        vpn.connectToVpn("test", DockerContainer::WireGuard, config);
        vpn.disconnectFromVpn();
        QTest::qWait(2300);
        QCOMPARE(vpn.starts, 7);
        QCOMPARE(vpn.connectionState(), Vpn::Disconnected);

        vpn.results = { Vpn::Unknown };
        vpn.connectToVpn("test", DockerContainer::Awg2, config);
        const auto timers = vpn.findChildren<QTimer *>(QString(), Qt::FindDirectChildrenOnly);
        int deadlines = 0;
        for (auto *timer : timers) {
            if (timer->isActive() && timer->isSingleShot()) {
                timer->start(0);
                ++deadlines;
            }
        }
        QCOMPARE(deadlines, 1);
        QTRY_COMPARE(vpn.connectionState(), Vpn::Error);
        QCOMPARE(vpn.lastError(), ErrorCode::AmneziaServiceConnectionFailed);
    }

    void routeReconnect()
    {
        if (!qEnvironmentVariableIsSet("AMNEZIA_OFFLINE_TEST"))
            QSKIP("Requires offline IPC");
        class Protocol : public VpnProtocol
        {
        public:
            explicit Protocol(const QJsonObject &config) : VpnProtocol(config)
            {
            }
            ErrorCode start() override
            {
                setConnectionState(Vpn::Connected);
                return ErrorCode::NoError;
            }
            void stop() override
            {
                QTimer::singleShot(10, this, [this] { setConnectionState(Vpn::Disconnected); });
            }
        };
        class OfflineConnection : public VpnConnection
        {
        public:
            using VpnConnection::VpnConnection;
            int starts = 0;
            QJsonObject config;
            VpnProtocol *makeProtocol(DockerContainer, const QJsonObject &data) override
            {
                ++starts;
                config = data;
                return new Protocol(data);
            }
        };
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        auto *repo = m_coreController->m_appSettingsRepository;
        repo->setRouteMode(RouteMode::VpnAllExceptSites);
        repo->setSitesSplitTunnelingEnabled(true);
        OfflineConnection vpn(m_coreController->m_serversRepository, repo);
        vpn.setRouteFolder(temp.path());
        auto save = [&](const QString &name, QByteArray data) {
            QFile file(temp.filePath(name));
            QVERIFY(file.open(QIODevice::WriteOnly | QIODevice::Truncate));
            QCOMPARE(file.write(data), data.size());
        };
        save("amnezia.json", R"([{"hostname":"192.0.2.1"}])");
        save("amnezia_my.json", R"([{"hostname":"192.0.2.2"}])");
        vpn.connectToVpn("test", DockerContainer::None, { { "hostName", "127.0.0.1" }, { "marker", 42 } });
        QCOMPARE(vpn.connectionState(), Vpn::Connected);
        QCOMPARE(vpn.config["splitTunnelSites"].toArray().size(), 2);
        save("amnezia_my.json", "invalid");
        vpn.importRoutes();
        QCOMPARE(vpn.starts, 1);
        QCOMPARE(vpn.connectionState(), Vpn::Connected);
        save("amnezia_my.json", R"([{"hostname":"192.0.2.3"}])");
        vpn.reconnectToVpn();
        QTRY_COMPARE(vpn.starts, 2);
        QCOMPARE(vpn.config["marker"].toInt(), 42);
        QVERIFY(vpn.config["splitTunnelSites"].toArray().contains("192.0.2.3"));
        QVERIFY(!vpn.config["splitTunnelSites"].toArray().contains("192.0.2.2"));
        save("amnezia.json", R"([{"hostname":"192.0.2.4"}])");
        vpn.importRoutes();
        QCOMPARE(vpn.connectionState(), Vpn::Reconnecting);
        QTRY_COMPARE(vpn.starts, 3);
        QCOMPARE(vpn.connectionState(), Vpn::Connected);
        QVERIFY(vpn.config["splitTunnelSites"].toArray().contains("192.0.2.4"));
        static thread_local VpnConnection *disconnectDuringCleanup = nullptr;
        static QtMessageHandler previousHandler = nullptr;
        previousHandler = qInstallMessageHandler([](QtMsgType type, const QMessageLogContext &context, const QString &message) {
            if (disconnectDuringCleanup && message == "IpcClient::withInterface(): Service is not running") {
                auto *connection = disconnectDuringCleanup;
                disconnectDuringCleanup = nullptr;
                QMetaObject::invokeMethod(connection, &VpnConnection::disconnectFromVpn, Qt::QueuedConnection);
                QCoreApplication::processEvents();
            }
            if (previousHandler)
                previousHandler(type, context, message);
        });
        const auto restoreHandler = qScopeGuard([] {
            disconnectDuringCleanup = nullptr;
            qInstallMessageHandler(previousHandler);
        });

        vpn.importRoutes();
        QCOMPARE(vpn.connectionState(), Vpn::Reconnecting);
        disconnectDuringCleanup = &vpn;
        QTRY_COMPARE(vpn.connectionState(), Vpn::Disconnected);
        QVERIFY(!disconnectDuringCleanup);
        QCOMPARE(vpn.starts, 3);
        repo->setRouteMode(RouteMode::VpnOnlyForwardSites);
        vpn.importRoutes();
        QCOMPARE(vpn.starts, 3);
        QVERIFY(repo->vpnSites(RouteMode::VpnOnlyForwardSites).isEmpty());
        vpn.disconnectFromVpn();
    }

#endif

    void testRolesAndSignals()
    {
        QSignalSpy finishedSpy(m_coreController->m_ipSplitTunnelingUiController, &IpSplitTunnelingUiController::finished);
        QSignalSpy errorOccurredSpy(m_coreController->m_ipSplitTunnelingUiController, &IpSplitTunnelingUiController::errorOccurred);
        QSignalSpy isSplitTunnelingChangedSpy(m_coreController->m_ipSplitTunnelingUiController, &IpSplitTunnelingUiController::isSplitTunnelingEnabledChanged);

        m_coreController->m_ipSplitTunnelingUiController->toggleSplitTunneling(true);
        QVERIFY2(isSplitTunnelingChangedSpy.count() == 1, "isSplitTunnelingChangedSpy signal should be emitted");
        QVERIFY2(m_coreController->m_ipSplitTunnelingUiController->isSplitTunnelingEnabled() == true, "ipSplitTunneling should be enabled");

        m_coreController->m_ipSplitTunnelingUiController->toggleSplitTunneling(false);
        QVERIFY2(isSplitTunnelingChangedSpy.count() == 2, "isSplitTunnelingChangedSpy signal should be emitted 2nd time");
        QVERIFY2(m_coreController->m_ipSplitTunnelingUiController->isSplitTunnelingEnabled() == false, "ipSplitTunneling should be disabled");

        QString site = "2ip.io";

        m_coreController->m_ipSplitTunnelingUiController->addSite(site);
        m_coreController->m_ipSplitTunnelingUiController->addSite("whatismyipaddress.com");
        m_coreController->m_ipSplitTunnelingUiController->updateModel();
        QVERIFY2(finishedSpy.count() == 2, "finished signal should be emitted 2 times");
        QVERIFY2(m_coreController->m_ipSplitTunnelingModel->rowCount() == 2, "IpSplitTunnelingModel should have 2 rows");

        QModelIndex siteModelIndex = m_coreController->m_ipSplitTunnelingModel->index(0, 0);
        QVERIFY2(siteModelIndex.isValid(), "Ip model index should be valid");

        auto siteUrl = m_coreController->m_ipSplitTunnelingModel->data(siteModelIndex, IpSplitTunnelingModel::UrlRole);
        QCOMPARE(siteUrl, normalizeHostname(site));

        auto siteIp = m_coreController->m_ipSplitTunnelingModel->data(siteModelIndex, IpSplitTunnelingModel::IpRole);
        QVERIFY2(siteIp.isNull() == false, "Ip should not be empty");

        m_coreController->m_ipSplitTunnelingUiController->removeSite(0);
        m_coreController->m_ipSplitTunnelingUiController->updateModel();
        QVERIFY2(finishedSpy.count() == 3, "finished signal should be emitted");
        QVERIFY2(m_coreController->m_ipSplitTunnelingModel->rowCount() == 1, "IpSplitTunnelingModel should have 1 row");

        QTemporaryDir tempDir;
        QVERIFY2(tempDir.isValid(), "Temporary directory should be created");

        const QString sitesFile = tempDir.filePath(QStringLiteral("sites.json"));
        {
            QFile file(sitesFile);
            QVERIFY2(file.open(QIODevice::WriteOnly), "Sites import file should be writable");
            file.write(R"([
                {"hostname": "example.com", "ip": "93.184.216.34"},
                {"hostname": "test.org", "ip": "1.2.3.4"}
            ])");
        }

        m_coreController->m_ipSplitTunnelingUiController->importSites(sitesFile, true);
        m_coreController->m_ipSplitTunnelingUiController->updateModel();
        QVERIFY2(errorOccurredSpy.count() == 0, "errorOccurred signal should not be emitted");
        QVERIFY2(finishedSpy.count() == 4, "finished signal should be emitted");
        QVERIFY2(m_coreController->m_ipSplitTunnelingModel->rowCount() > 1, "IpSplitTunnelingModel should have more than 1 row");

        const QString exportFile = tempDir.filePath(QStringLiteral("test_ips_export.json"));
        m_coreController->m_ipSplitTunnelingUiController->exportSites(exportFile);
        QVERIFY2(finishedSpy.count() == 5, "finished signal should be emitted");

        m_coreController->m_ipSplitTunnelingUiController->removeSites();
        m_coreController->m_ipSplitTunnelingUiController->updateModel();
        QVERIFY2(finishedSpy.count() == 6, "finished signal should be emitted");
        QVERIFY2(m_coreController->m_ipSplitTunnelingModel->rowCount() == 0, "IpSplitTunnelingModel should have 0 rows");
    }
};

QTEST_MAIN(TestUiIpModelAndController)
#include "testUiIpModelAndController.moc"
