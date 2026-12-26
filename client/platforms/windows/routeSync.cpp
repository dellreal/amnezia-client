#include "routeSync.h"
#include "core/repositories/secureAppSettingsRepository.h"
#include "managedRoutes.h"

#include <QCryptographicHash>
#include <QDateTime>
#include <QDir>
#include <QEventLoop>
#include <QFileInfo>
#include <QFutureWatcher>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLockFile>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QRegularExpression>
#include <QSaveFile>
#include <QtConcurrentRun>
#include <algorithm>

namespace
{
    using managedRoutes::Range;
    constexpr int fileLimit = 8000000;
    const QString personal = "amnezia_my.json";
    const QString shared = "amnezia.json";

    QString defaultFolder()
    {
        const auto root = qEnvironmentVariable("APPDATA");
        return QDir::isAbsolutePath(root) ? QDir(root).filePath("AmneziaVPN.ORG/AmneziaVPN/lists") : QString();
    }

    bool ensureFolder(const QDir &dir)
    {
        return dir.exists() || (dir.path() == defaultFolder() && dir.mkpath("."));
    }

    QByteArray readFile(const QString &path)
    {
        QFile file(path);
        if (!file.open(QIODevice::ReadOnly) || file.size() > fileLimit)
            return { };
        return file.read(fileLimit + 1);
    }

    bool saveFile(const QString &path, const QByteArray &data)
    {
        if (data.isEmpty() || QFileInfo(path).isSymLink())
            return false;
        if (readFile(path) == data)
            return true;
        if (!QDir().mkpath(QFileInfo(path).absolutePath()))
            return false;
        QSaveFile file(path);
        return file.open(QIODevice::WriteOnly) && file.write(data) == data.size() && file.commit();
    }

    QByteArray get(QNetworkAccessManager &network, const QString &url)
    {
        QNetworkRequest request { QUrl(url) };
        request.setRawHeader("User-Agent", "Amnezia-Dellreal");
        request.setTransferTimeout(25000);
        QScopedPointer<QNetworkReply> reply(network.get(request));
        QEventLoop loop;
        QTimer deadline;
        deadline.setSingleShot(true);
        QObject::connect(&deadline, &QTimer::timeout, reply.data(), &QNetworkReply::abort);
        QObject::connect(reply.data(), &QNetworkReply::downloadProgress, &loop, [&](qint64 received, qint64 total) {
            if (received > fileLimit || total > fileLimit)
                reply->abort();
        });
        QObject::connect(reply.data(), &QNetworkReply::finished, &loop, &QEventLoop::quit);
        deadline.start(45000);
        loop.exec();
        if (reply->error() != QNetworkReply::NoError || reply->bytesAvailable() > fileLimit)
            return { };
        return reply->readAll();
    }

    bool source(QNetworkAccessManager &network, const QDir &cache, bool lib, QList<Range> &ranges)
    {
        const QString repo = lib ? "lib4u/amnezia-tunneling-ru" : "w1zardz/amnezia-vpn-russia-split-tunneling";
        const QString name = lib ? "amnezia-ip.json" : "amnezia-ru-direct-ip.json";
        const QString base = "https://github.com/" + repo + "/releases/";
        const QString download = base + (lib ? "download/latest/" : "latest/download/");
        QByteArray digest;
        if (lib) {
            const auto assets = get(network, base + "expanded_assets/latest");
            const auto link = ("/" + repo + "/releases/download/latest/" + name + "\"").toUtf8();
            const auto pos = assets.indexOf(link);
            const auto hash = assets.indexOf("sha256:", pos);
            const auto next = assets.indexOf("/releases/download/", pos + link.size());
            if (pos < 0 || hash < 0 || (next >= 0 && hash >= next))
                return false;
            digest = assets.mid(hash + 7, 64);
        } else {
            const auto manifest = QJsonDocument::fromJson(get(network, download + "manifest.json")).object();
            digest = manifest["sha256"].toObject().value(name).toString().toLatin1();
        }
        if (digest.size() != 64)
            return false;
        const auto path = cache.filePath(name);
        auto data = readFile(path);
        auto verified = [&] { return QCryptographicHash::hash(data, QCryptographicHash::Sha256).toHex() == digest; };
        if (!verified())
            data = get(network, download + name);
        if (!verified())
            return false;
        const auto rows = QJsonDocument::fromJson(data).array();
        if (rows.size() < 100 || rows.size() > 50000)
            return false;
        quint64 total = 0;
        for (const auto &row : rows) {
            Range range;
            if (!managedRoutes::parse(row.toObject()["hostname"].toString(), range))
                return false;
            const quint64 count = quint64(range.second) - range.first + 1;
            total += count;
            if (count > (1u << 20) || total > 80000000 || range.first >= 0xe0000000u
                || QHostAddress(range.first).isLoopback() || QHostAddress(range.first).isPrivateUse())
                return false;
            ranges.append(range);
        }
        return saveFile(path, data);
    }

    QByteArray compact(QList<Range> ranges)
    {
        std::sort(ranges.begin(), ranges.end());
        QJsonArray output;
        for (qsizetype i = 0; i < ranges.size();) {
            quint64 first = ranges[i].first;
            quint64 last = ranges[i++].second;
            while (i < ranges.size() && ranges[i].first <= last + 1)
                last = std::max<quint64>(last, ranges[i++].second);
            while (first <= last) {
                int bits = 32;
                quint64 length = 1;
                while (length < (1u << 28) && !(first & length) && first + 2 * length - 1 <= last) {
                    length *= 2;
                    --bits;
                }
                QString host = QHostAddress(quint32(first)).toString();
                if (bits != 32)
                    host += "/" + QString::number(bits);
                Range check;
                if (!managedRoutes::parse(host, check))
                    return { };
                output.append(QJsonObject { { "hostname", host }, { "ip", "" } });
                first += length;
            }
        }
        if (output.isEmpty() || output.size() > 50000)
            return { };
        return QJsonDocument(output).toJson(QJsonDocument::Compact);
    }

    managedRoutes::Statistics generate(const QDir &dir, const QDir &cache, bool lib, bool wizard, bool compare)
    {
        if (!ensureFolder(dir) || (!lib && !wizard) || !QDir().mkpath(cache.absolutePath()))
            return { };
        QLockFile lock(cache.filePath("sync.lock"));
        if (!lock.tryLock(2000))
            return { };
        QList<Range> ranges;
        QNetworkAccessManager network;
        if ((lib && !source(network, cache, true, ranges)) || (wizard && !source(network, cache, false, ranges)))
            return { };
        const auto bytes = compact(ranges);
        if (bytes.isEmpty())
            return { };
        const auto path = dir.filePath(shared);
        const auto previous = readFile(path);
        if (previous != bytes && QFileInfo::exists(path) && !saveFile(cache.filePath("previous/" + shared), previous))
            return { };
        if (!saveFile(path, bytes))
            return { };
        return managedRoutes::statistics(compare ? previous : QByteArray(), bytes);
    }

    QByteArray fingerprint(const QByteArray &github, const QByteArray &mine)
    {
        if (github.isEmpty() || mine.isEmpty())
            return { };
        QCryptographicHash hash(QCryptographicHash::Sha256);
        hash.addData(github);
        hash.addData(QByteArray(1, '\0'));
        hash.addData(mine);
        return hash.result().toHex();
    }
}

RouteSync::Lists RouteSync::readLists(const QString &folder)
{
    if (folder.isEmpty())
        return { };
    QDir dir(folder);
    const auto path = dir.filePath(personal);
    return parseLists(readFile(dir.filePath(shared)), QFileInfo::exists(path) ? readFile(path) : QByteArray("[]"));
}

bool RouteSync::awaitingFirstDownload(const QString &folder)
{
    return folder == defaultFolder() && !QFileInfo::exists(QDir(folder).filePath(shared));
}

RouteSync::Lists RouteSync::prepareImport(const QString &folder, const QVariantMap &manual)
{
    const QDir dir(folder);
    const auto path = dir.filePath(personal);
    if (folder.isEmpty() || !QFileInfo::exists(dir.filePath(shared)) || QFileInfo(path).isSymLink())
        return {};
    if (manual.isEmpty() && QFileInfo::exists(path))
        return readLists(folder);

    QLockFile lock(path + ".lock");
    if (!lock.tryLock())
        return {};
    const bool exists = QFileInfo::exists(path);
    const auto original = exists ? readFile(path) : QByteArray("[]");
    const auto document = QJsonDocument::fromJson(original);
    if (!document.isArray())
        return {};
    auto rows = document.array();
    QHash<QString, qsizetype> positions;
    for (qsizetype i = 0; i < rows.size(); ++i)
        positions.insert(rows.at(i).toObject()["hostname"].toString().toLower(), i);

    for (auto it = manual.cbegin(); it != manual.cend(); ++it) {
        const auto host = it.key().toLower();
        const auto index = positions.value(host, -1);
        auto row = index < 0 ? QJsonObject { { "hostname", host } } : rows.at(index).toObject();
        if (row.contains("ips") && !row["ips"].isArray())
            return {};
        auto ips = row.value("ips").toArray();
        const auto addresses = SecureAppSettingsRepository::siteIpList(it.value());
        for (const auto &ip : addresses)
            if (ip != row.value("ip").toString() && !ips.contains(ip))
                ips.append(ip);
        if (!ips.isEmpty())
            row.insert("ips", ips);
        if (index < 0) {
            positions.insert(host, rows.size());
            rows.append(row);
        } else {
            rows.replace(index, row);
        }
    }
    const bool dirty = !exists || rows != document.array();
    const auto bytes = dirty ? QJsonDocument(rows).toJson(QJsonDocument::Indented) : original;
    if (bytes.size() > fileLimit)
        return {};
    const auto lists = parseLists(readFile(dir.filePath(shared)), bytes);
    if (lists.digest.isEmpty() || !dirty)
        return lists;
    if (exists != QFileInfo::exists(path) || (exists && readFile(path) != original) || !saveFile(path, bytes))
        return {};
    return lists;
}

RouteSync::Lists RouteSync::parseLists(const QByteArray &github, const QByteArray &mine)
{
    const auto rows = QJsonDocument::fromJson(github).array();
    const auto local = QJsonDocument::fromJson(mine);
    if (rows.isEmpty() || rows.size() > 50000 || !local.isArray() || local.array().size() > 50000)
        return { };
    Lists result;
    Range range;
    quint64 total = 0;
    for (const auto &row : rows) {
        const auto host = row.toObject()["hostname"].toString();
        if (!managedRoutes::parse(host, range) || range.first >= 0xe0000000u || QHostAddress(range.first).isLoopback()
            || QHostAddress(range.first).isPrivateUse())
            return { };
        total += quint64(range.second) - range.first + 1;
        if (total > 160000000)
            return { };
        result.sites.insert(host, QStringList());
    }
    const auto sharedKeys = QJsonDocument(QJsonArray::fromStringList(result.sites.keys())).toJson(QJsonDocument::Compact);
    QVariantMap personalSites;
    static const QRegularExpression domain(
            QStringLiteral(R"(^(?=.{1,253}$)(?:[a-z0-9_-]{1,63}\.)+[a-z][a-z0-9-]{0,62}$)"));
    for (const auto &entry : local.array()) {
        const auto row = entry.toObject();
        const QString host = row["hostname"].toString().toLower();
        if ((!managedRoutes::parse(host, range) && !domain.match(QString::fromLatin1(QUrl::toAce(host))).hasMatch())
            || (row.contains("ips") && !row["ips"].isArray()) || (row.contains("ip") && !row["ip"].isString()))
            return { };
        auto addresses = row["ips"].toArray();
        if (!row["ip"].toString().isEmpty())
            addresses.append(row["ip"]);
        QStringList ips = result.sites.value(host).toStringList();
        if (addresses.size() + ips.size() > 4096)
            return { };
        for (const auto &ip : addresses) {
            if (!managedRoutes::parse(ip.toString(), range) || range.first != range.second)
                return { };
            ips.append(ip.toString());
        }
        ips.removeDuplicates();
        result.sites.insert(host, ips);
        ips.sort();
        personalSites.insert(host, ips);
    }
    result.legacyDigest = fingerprint(github, mine);
    result.digest = fingerprint(sharedKeys, QJsonDocument::fromVariant(personalSites).toJson(QJsonDocument::Compact));
    return result;
}

RouteSync::RouteSync(const QString &stateDir, SecureAppSettingsRepository *repository, QObject *parent)
    : QObject(parent), m_settings(stateDir + "/routes.ini", QSettings::IniFormat), m_repository(repository)
{
    m_timer.setSingleShot(true);
    connect(&m_timer, &QChronoTimer::timeout, this, [this] { refresh(false); });
    m_debounce.setSingleShot(true);
    connect(m_repository, &SecureAppSettingsRepository::sitesChanged, this, [this](amnezia::RouteMode mode) {
        if (mode == amnezia::RouteMode::VpnAllExceptSites)
            m_debounce.start(400);
    });
    connect(m_repository, &SecureAppSettingsRepository::settingsCleared, this, &RouteSync::checkFiles);
    connect(&m_watcher, &QFileSystemWatcher::directoryChanged, this, [this] { m_debounce.start(400); });
    connect(&m_watcher, &QFileSystemWatcher::fileChanged, this, [this] { m_debounce.start(400); });
    connect(&m_debounce, &QTimer::timeout, this, &RouteSync::checkFiles);
}

QVariantMap RouteSync::options() const
{
    const auto saved = m_settings.value("folder").toString();
    const auto path = saved.isEmpty() ? defaultFolder() : saved;
    const int hours = m_settings.value("interval", 1).toInt() * (m_settings.value("days").toBool() ? 24 : 1);
    return { { "enabled", m_settings.value("enabled", false).toBool() },
             { "folder", QUrl::fromLocalFile(path) },
             { "path", QDir::toNativeSeparators(path) },
             { "interval", hours },
             { "lib", m_settings.value("lib", true).toBool() },
             { "wizard", m_settings.value("wizard", true).toBool() },
             { "last", m_settings.value("last").toString() },
             { "imported", m_settings.value("imported").toString() },
             { "added", m_settings.value("added", -1).toInt() },
             { "removed", m_settings.value("removed", -1).toInt() },
             { "count", m_settings.value("count", 0).toInt() } };
}

void RouteSync::checkFiles()
{
    const auto revision = ++m_revision;
    const auto path = options()["folder"].toUrl().toLocalFile();
    if (path.isEmpty() || (awaitingFirstDownload(path)
                           && !m_settings.contains("last") && !m_settings.contains("digest"))) {
        m_importStatus.clear();
        emit changed();
        return;
    }
    const QDir dir(path);
    for (const auto &file : { path, dir.filePath(shared), dir.filePath(personal) })
        if (QFileInfo::exists(file) && !m_watcher.files().contains(file) && !m_watcher.directories().contains(file))
            m_watcher.addPath(file);

    struct Check
    {
        QString status;
        QByteArray migratedDigest;
    };
    auto *watcher = new QFutureWatcher<Check>(this);
    connect(watcher, &QFutureWatcherBase::finished, this, [this, watcher, revision] {
        watcher->deleteLater();
        if (revision != m_revision)
            return;
        const auto check = watcher->result();
        m_importStatus = check.status;
        if (!check.migratedDigest.isEmpty())
            m_settings.setValue("digest", check.migratedDigest);
        if (m_importStatus == "invalid" && m_watcher.directories().isEmpty())
            m_debounce.start(10000);
        emit changed();
    });
    const auto active = m_repository->vpnSites(amnezia::RouteMode::VpnAllExceptSites);
    const auto saved = m_settings.value("digest").toByteArray();
    watcher->setFuture(QtConcurrent::run([path, active, saved]() -> Check {
        const auto lists = readLists(path);
        if (lists.digest.isEmpty())
            return { "invalid", { } };
        if (active.size() != lists.sites.size() || (saved != lists.digest && saved != lists.legacyDigest))
            return { "pending", { } };
        for (auto it = lists.sites.cbegin(); it != lists.sites.cend(); ++it) {
            const auto current = active.constFind(it.key());
            if (current == active.cend())
                return { "pending", { } };
            const auto ips = current.value().toStringList();
            for (const auto &ip : it.value().toStringList())
                if (!ips.contains(ip))
                    return { "pending", { } };
        }
        return { "current", saved == lists.legacyDigest ? lists.digest : QByteArray() };
    }));
    emit changed();
}

void RouteSync::start()
{
    emit folderChanged(options()["folder"].toUrl().toLocalFile());
    checkFiles();
    if (options()["enabled"].toBool()) {
        m_timer.setInterval(std::chrono::milliseconds(1500));
        m_timer.start();
    }
}

void RouteSync::configure(bool enabled, const QUrl &folder, int interval, bool lib, bool wizard)
{
    if (busy())
        return;
    const QString path = QDir::fromNativeSeparators(folder.toLocalFile());
    if ((enabled && (!folder.isLocalFile() || path.isEmpty() || !ensureFolder(QDir(path)))) || (!lib && !wizard)
        || interval < 1 || interval > 2500000) {
        emit completed(false);
        emit changed();
        return;
    }
    const auto old = options();
    const bool moved = old["folder"].toUrl() != folder;
    const bool reload = moved || old["lib"].toBool() != lib || old["wizard"].toBool() != wizard;
    m_settings.setValue("folder", path);
    m_settings.setValue("enabled", enabled);
    m_settings.remove("days");
    m_settings.setValue("interval", interval);
    m_settings.setValue("lib", lib);
    m_settings.setValue("wizard", wizard);
    if (moved) {
        m_settings.remove("last");
        m_settings.remove("count");
        m_settings.remove("added");
        m_settings.remove("removed");
        m_importStatus.clear();
        const auto paths = m_watcher.directories() + m_watcher.files();
        if (!paths.isEmpty())
            m_watcher.removePaths(paths);
        emit folderChanged(path);
    }
    m_settings.sync();
    m_timer.stop();
    checkFiles();
    if (enabled && (reload || !old["enabled"].toBool()))
        refresh(true);
    else
        schedule();
}

void RouteSync::schedule()
{
    if (options()["enabled"].toBool()) {
        m_timer.setInterval(std::chrono::hours(options()["interval"].toInt()));
        m_timer.start();
    }
}

void RouteSync::updateNow()
{
    refresh(true);
}

void RouteSync::refresh(bool manual)
{
    const auto config = options();
    if (busy()) {
        schedule();
        return;
    }
    if (config["path"].toString().isEmpty())
        return;
    m_timer.stop();
    m_busy = true;
    emit changed();
    const QDir dir(config["folder"].toUrl().toLocalFile());
    const auto cache = QFileInfo(m_settings.fileName()).dir();
    const bool lib = config["lib"].toBool();
    const bool wizard = config["wizard"].toBool();
    const bool compare = !config["last"].toString().isEmpty();
    auto *watcher = new QFutureWatcher<managedRoutes::Statistics>(this);
    connect(watcher, &QFutureWatcherBase::finished, this, [this, watcher, manual] {
        const auto stats = watcher->result();
        watcher->deleteLater();
        m_busy = false;
        if (stats.count > 0) {
            m_settings.setValue("last", QDateTime::currentDateTime().toString("dd.MM.yyyy HH:mm"));
            m_settings.setValue("count", stats.count);
            m_settings.setValue("added", stats.added);
            m_settings.setValue("removed", stats.removed);
            m_settings.sync();
        }
        checkFiles();
        if (manual || !stats.count)
            emit completed(stats.count > 0);
        schedule();
    });
    watcher->setFuture(QtConcurrent::run(
            [dir, cache, lib, wizard, compare] { return generate(dir, cache, lib, wizard, compare); }));
}

void RouteSync::importNow()
{
    if (busy())
        return;
    m_importing = true;
    emit changed();
    emit importRequested();
}

void RouteSync::imported(const QByteArray &digest, bool manual)
{
    if (manual)
        m_importing = false;
    if (!digest.isEmpty()) {
        m_settings.setValue("digest", digest);
        m_settings.setValue("imported", QDateTime::currentDateTime().toString("dd.MM.yyyy HH:mm"));
        m_settings.sync();
    }
    checkFiles();
    if (manual || digest.isEmpty())
        emit importCompleted(!digest.isEmpty());
}
