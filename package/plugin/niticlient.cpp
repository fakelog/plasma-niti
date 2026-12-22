#include "niticlient.h"

#include <QFile>
#include <QJsonDocument>
#include <QXmlStreamReader>
#include <cerrno>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <utility>
#include <QProcess>
#include <QRegularExpression>
#include <QStandardPaths>
#include <algorithm>
#include <arpa/inet.h>
#include <memory>

namespace {
const QString unavailable = QStringLiteral("org.niti.error.ServiceUnavailable");
const QString notFound = QStringLiteral("org.niti.error.NotFound");
}

NitiClient::NitiClient(QObject *parent)
    : NitiClient(new NitiDbus(QDBusConnection::systemBus()),
                 QStandardPaths::locate(QStandardPaths::GenericDataLocation,
                     "plasma/plasmoids/org.kde.plasma.networkmanagement/contents/scripts/backend.py"), parent)
{
}

NitiClient::NitiClient(NitiApi *api, const QString &script, QObject *parent)
    : QObject(parent), m_script(script), m_api(api)
{
    m_api->setParent(this);
    connect(this, &NitiClient::vpnChanged, this, &NitiClient::vpnActionsChanged);
    connect(this, &NitiClient::vpnBusyChanged, this, &NitiClient::vpnActionsChanged);
    m_clock.start();
    m_meter.setInterval(1500);
    connect(&m_meter, &QTimer::timeout, this, &NitiClient::sampleTraffic);
    m_legacyRefresh.setInterval(30000);
    connect(&m_legacyRefresh, &QTimer::timeout, this, [this] {
        if (m_legacyRefresh.isActive())
            reloadLegacy();
    });
    m_refresh.setSingleShot(true);
    m_refresh.setInterval(120);
    connect(&m_refresh, &QTimer::timeout, this, &NitiClient::refreshStatus);
    connect(m_api, &NitiApi::networkChanged, this, &NitiClient::invalidateStatus);
    connect(m_api, &NitiApi::networkTopologyChanged, this, [this] {
        ++m_actionRev;
        ++m_radioRev;
        m_wifiReady = m_radioChanging = false;
        invalidateStatus();
        invalidateScan();
        if (std::exchange(m_actionPending, false))
            clearBanner();
    });
    connect(m_api, &NitiApi::profilesChanged, this, [this](const QString &id, bool deleted) {
        if (!m_ownerAvailable)
            return;
        if (!id.isEmpty()) {
            if (deleted)
                forgetProfile(id);
            else {
                m_nonLegacyIds.insert(id);
                if (m_diagnosticsProfile == id && !m_managedIds.contains(id))
                    loadVpnDiagnostics({});
            }
        }
        reloadProfiles();
        reloadLinks();
    });
    connect(m_api, &NitiApi::capabilitiesChanged, this, [this] {
        if (!m_ownerAvailable)
            return;
        ++m_discoveryRev;
        ++m_profileRev;
        m_discovering = m_profilesPending = false;
        m_profileMethods.clear();
        resetVpnObservation(false);
        Q_EMIT vpnActionsChanged();
        reloadLinks();
        reconcile();
    });
    connect(m_api, &NitiApi::linksChanged, this, [this](const QString &failure) {
        if (!m_ownerAvailable)
            return;
        reloadLinks();
        if (!failure.isEmpty())
            vpnFailure(failure);
    });
    connect(m_api, &NitiApi::credentialsChanged, this, &NitiClient::reloadCertificates);
    connect(m_api, &NitiApi::ownerChanged, this, [this](bool available) {
        ++m_discoveryRev;
        ++m_profileRev;
        ++m_linkRev;
        ++m_certRev;
        ++m_legacyRev;
        m_ownerAvailable = available;
        m_discovered = m_discovering = m_profilesPending = m_readingLegacy = m_legacyLoaded = false;
        m_profilesLoaded = m_linksLoaded = m_linksPending = m_certsLoaded = false;
        m_profileMethods.clear();
        m_observationReference.clear();
        resetVpnObservation(false);
        m_managed.clear();
        m_links.clear();
        m_ca.clear();
        m_personal.clear();
        m_service.clear();
        m_legacyProfiles.clear();
        m_legacySas.clear();
        m_operations.clear();
        loadVpnDiagnostics({});
        mergeVpn();
        Q_EMIT certificatesChanged();
        if (vpnBusy())
            finishProfileWrite(unavailable);
        else if (!available)
            vpnFailure(unavailable);
        else
            clearVpnError();
        reconcile();
    });
}

void NitiClient::start()
{
    if (m_started)
        return;
    m_started = true;
    refreshStatus();
    reconcile();
}

void NitiClient::reconcile()
{
    if (!m_started || !m_ownerAvailable || m_discovering || (m_discovered && !m_profileMethods.isEmpty()))
        return;
    m_discovering = true;
    if (m_observationSupported)
        resetVpnObservation(false);
    m_api->discover([this, rev = m_discoveryRev](NitiApi::Capabilities capabilities, QString error) {
        if (rev != m_discoveryRev)
            return;
        m_discovering = false;
        if (!error.isEmpty()) {
            vpnFailure(error);
            return;
        }
        m_profileMethods = std::move(capabilities.profileMethods);
        resetVpnObservation(capabilities.vpnObservation);
        if (!m_vpnError.isEmpty())
            clearVpnError();
        if (!m_profileMethods.contains("list"))
            vpnFailure("org.niti.error.NotInstalled");
        if (m_discovered) {
            reloadProfiles();
            if (m_profileMethods.contains("list") && !m_legacyLoaded)
                reloadLegacy();
            return;
        }
        m_discovered = true;
        if (m_profileMethods.contains("list"))
            refreshVpn();
        else
            reloadLinks();
        reloadCertificates();
    });
}

NitiClient::AdapterCommand NitiClient::adapterCommand(const QStringList &args, const QString &script)
{
    const auto command = args.value(0);
    if (command == "network_status" || command == "wifi_scan" || command == "wifi_connect"
            || command == "wifi_disconnect" || command == "wifi_radio" || command == "link_action"
            || command == "flush_dns" || command == "service_action")
        return {"/usr/lib/niti/niti-network", args};

    if (!script.isEmpty() && (command == "vpn_status" || command == "vpn_save"
            || command == "vpn_delete" || command == "vpn_connect" || command == "vpn_disconnect"
            || command == "vpn_diagnostics" || command == "open_settings"))
        return {"python3", QStringList{script} + args};

    return {};
}

// No shell, no string commands. Ignore process stderr and never reflect user
// input on a failed call. Only the transitional operations go through here.
void NitiClient::run(const QStringList &args, Reply done, QByteArray input)
{
    if (m_adapter) {
        m_adapter(args, std::move(done), input);
        return;
    }
    const auto route = adapterCommand(args, m_script);
    if (route.program.isEmpty()) {
        done({}, tr("Network adapter unavailable"));
        return;
    }
    auto *proc = new QProcess(this);
    auto env = QProcessEnvironment::systemEnvironment();
    env.remove("NITI_SECRET_B64");
    proc->setProcessEnvironment(env);
    proc->setStandardErrorFile(QProcess::nullDevice());
    connect(proc, &QProcess::errorOccurred, this, [proc, done](QProcess::ProcessError error) {
        if (error == QProcess::FailedToStart) {
            proc->deleteLater();
            done({}, tr("Cannot start network adapter"));
        }
    });
    connect(proc, &QProcess::finished, this, [proc, done](int code, QProcess::ExitStatus status) {
        proc->deleteLater();
        const auto doc = QJsonDocument::fromJson(proc->readAllStandardOutput());
        if (code != 0 || status != QProcess::NormalExit || !doc.isObject()) {
            done({}, tr("Network adapter failed"));
            return;
        }
        auto result = doc.toVariant().toMap();
        QString error = result.value("error").toString();
        if (!result.value("success", true).toBool() || !result.value("ok", true).toBool() || !error.isEmpty()) {
            if (error == "owner_conflict" || error == "iwd_ip_conflict")
                error = tr("Multiple providers manage the interface. No change was made.");
            else if (error == "iwd_ip_unknown")
                error = tr("Cannot confirm that iwd IP configuration is disabled.");
            else if (!QRegularExpression("^[a-z_]{1,64}$").match(error).hasMatch())
                error = tr("Operation failed");
            done({}, error);
            return;
        }
        done(result, {});
    });
    proc->start(route.program, route.arguments);
    if (!input.isEmpty()) {
        proc->write(input);
        input.fill(0);
    }
    proc->closeWriteChannel();
    QTimer::singleShot(125000, proc, [proc] {
        if (proc->state() != QProcess::NotRunning)
            proc->kill();
    });
}

void NitiClient::banner(const QString &text, bool failed)
{
    m_banner = text;
    m_failed = failed;
    Q_EMIT bannerChanged();
}

void NitiClient::clearBanner()
{
    banner({}, false);
}

QString NitiClient::wifiInterface() const
{
    return m_status.value("wifi").toMap().value("interface").toString();
}

void NitiClient::setMeterVisible(bool visible)
{
    if (visible == m_legacyRefresh.isActive())
        return;
    if (visible) {
        m_meter.start();
        m_legacyRefresh.start();
    } else {
        m_meter.stop();
        m_legacyRefresh.stop();
        m_previous.clear();
    }
}

void NitiClient::sampleTraffic()
{
    auto links = m_status.value("links").toList();
    const qint64 now = m_clock.elapsed();
    QHash<QString, Sample> next;
    static const QRegularExpression namePattern("^[a-zA-Z0-9_.-]{1,15}$");
    for (QVariant &item : links) {
        auto link = item.toMap();
        const auto name = link.value("name").toString();
        if (!link.value("connected").toBool() || !namePattern.match(name).hasMatch()
                || name == "." || name == "..")
            continue;
        const auto counter = [&name](const QString &suffix) {
            QFile f("/sys/class/net/" + name + "/statistics/" + suffix);
            if (!f.open(QIODevice::ReadOnly))
                return qint64(-1);
            bool ok;
            const auto value = f.readLine().trimmed().toLongLong(&ok);
            return ok ? value : qint64(-1);
        };
        const Sample current{now, counter("rx_bytes"), counter("tx_bytes")};
        if (current.rx < 0 || current.tx < 0)
            continue;
        next.insert(name, current);
        const auto previous = m_previous.constFind(name);
        if (previous == m_previous.cend() || previous->time >= now)
            continue;
        const double seconds = (now - previous->time) / 1000.0;
        link["rx_speed"] = qMax(0.0, (current.rx - previous->rx) / seconds);
        link["tx_speed"] = qMax(0.0, (current.tx - previous->tx) / seconds);
        item = link;
    }
    m_previous = next;
    if (links != m_status.value("links").toList()) {
        m_status["links"] = links;
        Q_EMIT backendDataChanged();
    }
}

void NitiClient::invalidateStatus()
{
    ++m_statusRev;
    if (m_started && !m_refresh.isActive())
        m_refresh.start();
}

void NitiClient::invalidateScan()
{
    ++m_scanRev;
    const bool wasScanning = std::exchange(m_scanning, false);
    const bool hadNetworks = !m_networks.isEmpty();
    m_networks.clear();
    if (wasScanning)
        Q_EMIT isScanningChanged();
    if (hadNetworks)
        Q_EMIT wifiNetworksChanged();
}

void NitiClient::refreshStatus()
{
    if (m_reading) {
        m_reread = true;
        return;
    }
    m_reading = true;
    run({"network_status"}, [this, rev = m_statusRev](QVariantMap result, QString error) {
        m_reading = false;
        if (std::exchange(m_reread, false) && !m_refresh.isActive())
            m_refresh.start();
        if (rev != m_statusRev || m_radioChanging)
            return;
        const auto old = wifiInterface();
        m_status = result;
        m_statusError = error;
        for (const auto &item : result.value("links").toList()) {
            const auto link = item.toMap();
            const auto reason = link.value("error").toString();
            if (reason == "owner_conflict" || reason.startsWith("iwd_ip_")) {
                m_statusError = tr("Cannot confirm exclusive IP management for %1.").arg(link.value("name").toString());
                break;
            }
        }
        m_wifiReady = result.value("wifi").toMap().value("available").toBool();
        if (old != wifiInterface() || !m_wifiReady)
            invalidateScan();
        Q_EMIT backendDataChanged();
    });
}

void NitiClient::scanWifi()
{
    if (m_scanning || !m_wifiReady)
        return;
    const auto rev = ++m_scanRev;
    m_scanning = true;
    Q_EMIT isScanningChanged();
    run({"wifi_scan", wifiInterface()}, [this, rev](QVariantMap result, QString error) {
        if (rev != m_scanRev)
            return;
        m_scanning = false;
        m_networks = result.value("networks").toList();
        Q_EMIT isScanningChanged();
        Q_EMIT wifiNetworksChanged();
        if (!error.isEmpty())
            banner(error, true);
    });
}

void NitiClient::action(const QStringList &args, const QByteArray &input, bool radio)
{
    ++m_statusRev;
    const auto rev = ++m_actionRev;
    const auto radioRev = radio ? ++m_radioRev : 0;
    m_actionPending = true;
    if (radio) {
        m_radioChanging = true;
        m_wifiReady = false;
        invalidateScan();
    }
    banner(tr("Applying changes…"), false);
    run(args, [this, rev, radioRev](QVariantMap, QString error) {
        const bool radioFinished = radioRev && radioRev == m_radioRev;
        if (radioFinished)
            m_radioChanging = false;
        if (rev == m_actionRev) {
            m_actionPending = false;
            if (error == "dhcp_unconfirmed")
                error = tr("Wi-Fi associated, but a new DHCPv4 lease could not be confirmed.");
            else if (error == "dhcp_status_unavailable")
                error = tr("Wi-Fi associated, but networkd did not report DHCPv4 status.");
            else if (error == "ip_configuration_timeout")
                error = tr("Wi-Fi associated, but waiting for IPv4 configuration timed out.");
            else if (error == "ip_configuration_failed")
                error = tr("Wi-Fi associated, but IP configuration failed.");
            banner(error.isEmpty() ? tr("Operation completed") : error, !error.isEmpty());
        } else if (!radioFinished) {
            return;
        }
        ++m_statusRev;
        refreshStatus();
    }, input);
}

void NitiClient::connectWifi(const QString &ssid, const QString &password, const QString &iface)
{
    action({"wifi_connect", ssid, iface, "--stdin"}, password.toUtf8());
}

void NitiClient::disconnectWifi(const QString &iface)
{
    action({"wifi_disconnect", iface});
}

void NitiClient::setRadio(bool on)
{
    action({"wifi_radio", on ? "on" : "off", wifiInterface()}, {}, true);
}

void NitiClient::executeLinkAction(const QString &verb, const QString &name,
                                   const QString &binding)
{
    if (QStringList{"connect", "disconnect", "renew", "reconfigure"}.contains(verb))
        action({"link_action", verb, name, binding});
}


void NitiClient::flushDns()
{
    action({"flush_dns"});
}

void NitiClient::vpnFailure(const QString &error)
{
    m_vpnError = error;
    Q_EMIT vpnErrorChanged();
}

void NitiClient::clearVpnError()
{
    vpnFailure({});
}

void NitiClient::reloadProfiles()
{
    if (!m_discovered || !m_profileMethods.contains("list"))
        return;
    m_profilesPending = true;
    Q_EMIT vpnActionsChanged();
    m_api->listProfiles([this, rev = ++m_profileRev](QVariantList rows, QString error) {
        if (rev != m_profileRev)
            return;
        m_profilesPending = false;
        m_managed = rows;
        m_profilesLoaded = error.isEmpty();
        if (!m_profilesLoaded)
            vpnFailure(error);
        mergeVpn();
    });
}

void NitiClient::reloadLinks()
{
    if (!m_discovered)
        return;
    m_linksPending = true;
    Q_EMIT vpnActionsChanged();
    m_api->listLinks([this, rev = ++m_linkRev](QVariantList rows, QString error) {
        if (rev != m_linkRev)
            return;
        m_linksPending = false;
        m_linksLoaded = error.isEmpty();
        m_links = m_linksLoaded ? rows : QVariantList{};
        if (!m_linksLoaded)
            vpnFailure(error);
        mergeVpn();
    });
}

void NitiClient::refreshVpn()
{
    if (!m_discovered || m_profileMethods.isEmpty()) {
        reconcile();
        return;
    }
    reloadProfiles();
    reloadLinks();
    reloadLegacy();
}

void NitiClient::reloadLegacy()
{
    if (!m_discovered || m_readingLegacy)
        return;
    m_readingLegacy = true;
    Q_EMIT vpnActionsChanged();
    run({"vpn_status"}, [this, rev = ++m_legacyRev](QVariantMap result, QString error) {
        if (rev != m_legacyRev)
            return;
        m_readingLegacy = false;
        m_legacyLoaded = error.isEmpty();
        m_service = m_legacyLoaded ? result.value("service").toMap() : QVariantMap{{"error", error}};
        m_legacyProfiles = m_legacyLoaded ? result.value("profiles").toList() : QVariantList{};
        m_legacySas = m_legacyLoaded ? result.value("sas").toList() : QVariantList{};
        mergeVpn();
    });
}

void NitiClient::mergeVpn()
{
    const bool wasManaged = m_managedIds.contains(m_diagnosticsProfile);
    const bool pendingManaged = m_managedIds.contains(m_pending);
    m_managedIds.clear();
    m_profiles = m_managed;
    m_sas.clear();
    for (const auto &profile : m_managed)
        m_managedIds.insert(profile.toMap().value("id").toString());
    // The helper may still report these IDs after deletion or owner replacement.
    m_nonLegacyIds.unite(m_managedIds);
    m_operations.removeIf([this](const auto &item) { return !m_managedIds.contains(item.key()); });
    if (!m_diagnosticsProfile.isEmpty()
            && (wasManaged ? !m_managedIds.contains(m_diagnosticsProfile) : !isLegacyProfile(m_diagnosticsProfile)))
        loadVpnDiagnostics({});
    if (pendingManaged && !m_managedIds.contains(m_pending) && m_pendingMethod != "DeleteProfile")
        finishProfileWrite(m_profilesLoaded ? notFound : unavailable);
    for (const auto &item : m_links) {
        const auto link = item.toMap();
        const auto id = link.value("profile_id").toString();
        if (link.value("type") != "vpn-profile" || !m_managedIds.contains(id))
            continue;
        const auto state = link.value("state").toString();
        m_sas.append(QVariantMap{{"id", id}, {"state", state == "Connected" ? "ESTABLISHED" : state}});
    }
    const auto notLegacy = [this](const QVariant &item) {
        return m_nonLegacyIds.contains(item.toMap().value("id").toString());
    };
    m_legacyProfiles.removeIf(notLegacy);
    m_legacySas.removeIf(notLegacy);
    if (m_profilesLoaded) {
        for (const auto &item : m_legacyProfiles) {
            auto profile = item.toMap();
            profile["legacy"] = true;
            m_profiles.append(profile);
        }
        m_sas += m_legacySas;
    }
    Q_EMIT vpnChanged();
}

void NitiClient::forgetProfile(const QString &id)
{
    m_nonLegacyIds.insert(id);
    m_operations.remove(id);
    m_managed.removeIf([&id](const QVariant &row) { return row.toMap().value("id") == id; });
    m_links.removeIf([&id](const QVariant &row) { return row.toMap().value("profile_id").toString() == id; });
    if (m_diagnosticsProfile == id)
        loadVpnDiagnostics({});
    if (m_pending == id && m_pendingMethod != "DeleteProfile")
        finishProfileWrite(notFound);
    mergeVpn();
}

void NitiClient::refreshCertificates()
{
    if (m_discovered)
        reloadCertificates();
    else
        reconcile();
}

void NitiClient::reloadCertificates()
{
    if (!m_discovered)
        return;
    struct Batch { QVariantList personal, ca; QString error; int left = 2; };
    const auto batch = std::make_shared<Batch>();
    const auto rev = ++m_certRev;
    for (const QString &kind : {QStringLiteral("personal"), QStringLiteral("ca")}) {
        m_api->listCredentials(kind, [this, rev, batch, kind](QVariantList rows, QString error) {
            if (rev != m_certRev)
                return;
            if (!error.isEmpty())
                batch->error = error;
            (kind == "ca" ? batch->ca : batch->personal) = rows;
            if (--batch->left)
                return;
            m_certsLoaded = batch->error.isEmpty();
            m_ca = m_certsLoaded ? batch->ca : QVariantList{};
            m_personal = m_certsLoaded ? batch->personal : QVariantList{};
            if (!m_certsLoaded)
                vpnFailure(batch->error);
            Q_EMIT certificatesChanged();
        });
    }
}

bool NitiClient::validImportedSubnets(const QStringList &subnets) const
{
    static const QRegularExpression cidr(QStringLiteral(
        "\\A([0-9.]+)/([1-9]|[12][0-9]|3[0-2])\\z"));
    QList<std::pair<quint64, quint64>> ranges;
    for (const auto &subnet : subnets) {
        const auto match = cidr.match(subnet);
        in_addr address{};
        if (!match.hasMatch() || inet_pton(AF_INET, match.captured(1).toLatin1().constData(), &address) != 1)
            return false;
        const quint64 size = quint64{1} << (32 - match.captured(2).toInt());
        const quint64 start = ntohl(address.s_addr) & ~(size - 1);
        ranges.append({start, start + size});
    }
    std::sort(ranges.begin(), ranges.end());
    quint64 covered = 0;
    for (const auto &[start, end] : ranges) {
        if (start > covered)
            return true;
        covered = std::max(covered, end);
    }
    return !ranges.isEmpty() && covered < (quint64{1} << 32);
}

QVariantMap NitiClient::importVpnProfile(const QUrl &url)
{
    const auto failure = [](const QString &text) {
        return QVariantMap{{QStringLiteral("error"), text}};
    };
    if (!url.isValid() || !url.isLocalFile())
        return failure(tr("Select a local VPN profile XML file."));
    const QString path = url.toLocalFile();
    if (path.isEmpty())
        return failure(tr("Select a local VPN profile XML file."));
    const QByteArray encoded = QFile::encodeName(path);
    if (encoded.contains('\0'))
        return failure(tr("The selected VPN profile is not a regular file."));
    const int fd = ::open(encoded.constData(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) {
        if (errno == ELOOP)
            return failure(tr("The selected VPN profile is not a regular file."));
        return failure(tr("The selected VPN profile cannot be read."));
    }
    struct stat st{};
    if (::fstat(fd, &st) != 0) {
        ::close(fd);
        return failure(tr("The selected VPN profile cannot be read."));
    }
    if (!S_ISREG(st.st_mode)) {
        ::close(fd);
        return failure(tr("The selected VPN profile is not a regular file."));
    }
    constexpr qint64 maxSize = 256 * 1024;
    if (st.st_size <= 0) {
        ::close(fd);
        return failure(tr("The selected VPN profile is empty."));
    }
    if (st.st_size > maxSize) {
        ::close(fd);
        return failure(tr("The selected VPN profile is too large."));
    }
    QFile file;
    if (!file.open(fd, QIODevice::ReadOnly, QFile::DontCloseHandle)) {
        const bool bad = errno == ELOOP;
        ::close(fd);
        return failure(bad ? tr("The selected VPN profile is not a regular file.")
                           : tr("The selected VPN profile cannot be read."));
    }
    const QByteArray data = file.read(maxSize + 1);
    const bool readFailed = file.error() != QFileDevice::NoError;
    file.close();
    if (readFailed) {
        ::close(fd);
        return failure(tr("The selected VPN profile cannot be read."));
    }
    if (::close(fd) != 0)
        return failure(tr("The selected VPN profile cannot be read."));
    if (data.size() > maxSize)
        return failure(tr("The selected VPN profile is too large."));
    if (data.isEmpty())
        return failure(tr("The selected VPN profile is not valid XML."));

    const QString invalid = tr("The selected file is not a supported VPN profile.");
    const QString malformed = tr("The selected VPN profile is not valid XML.");
    QString error;
    auto setInvalid = [&]() {
        if (error.isEmpty())
            error = invalid;
        return false;
    };
    auto setMalformed = [&]() {
        if (error.isEmpty())
            error = malformed;
        return false;
    };

    const auto validHost = [](const QString &value) {
        if (value.isEmpty() || value.size() > 253)
            return false;
        static const QRegularExpression pattern(QStringLiteral(
            "\\A[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
            "(?:\\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\\z"));
        return pattern.match(value).hasMatch();
    };
    const auto validIpv4 = [](const QString &value) {
        const auto parts = value.split(QLatin1Char('.'));
        if (parts.size() != 4)
            return false;
        for (const QString &part : parts) {
            if (part.isEmpty() || part.size() > 3)
                return false;
            for (const QChar ch : part) {
                if (ch < QLatin1Char('0') || ch > QLatin1Char('9'))
                    return false;
            }
            bool ok = false;
            const int number = part.toInt(&ok);
            if (!ok || number < 0 || number > 255)
                return false;
        }
        return true;
    };
    const auto validDomain = [](const QString &value) {
        if (value.isEmpty() || value.size() > 253)
            return false;
        static const QRegularExpression pattern(QStringLiteral(
            "\\A\\.?[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?"
            "(?:\\.[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?)*\\z"));
        return pattern.match(value).hasMatch();
    };
    const auto safeText = [](const QString &value, int limit) {
        if (value.isEmpty() || value.size() > limit)
            return false;
        for (const QChar ch : value) {
            if (ch.category() == QChar::Other_Control || ch.unicode() == 0)
                return false;
        }
        return true;
    };

    QXmlStreamReader reader(data);
    reader.setNamespaceProcessing(true);

    auto checkElement = [&]() -> bool {
        if (!reader.attributes().isEmpty() || !reader.namespaceDeclarations().isEmpty()
                || !reader.namespaceUri().isEmpty() || !reader.prefix().isEmpty())
            return setInvalid();
        return true;
    };
    auto readValue = [&](QString &value) -> bool {
        if (!checkElement())
            return false;
        value.clear();
        while (true) {
            const auto token = reader.readNext();
            if (reader.hasError())
                return setMalformed();
            if (token == QXmlStreamReader::DTD || token == QXmlStreamReader::EntityReference
                    || token == QXmlStreamReader::ProcessingInstruction)
                return setInvalid();
            if (token == QXmlStreamReader::Characters) {
                if (reader.isCDATA())
                    return setInvalid();
                value += reader.text().toString();
            } else if (token == QXmlStreamReader::Comment) {
                continue;
            } else if (token == QXmlStreamReader::EndElement) {
                break;
            } else if (token == QXmlStreamReader::StartElement) {
                return setInvalid();
            } else {
                return setMalformed();
            }
        }
        value = value.trimmed();
        return true;
    };
    auto readBool = [&](bool &out) -> bool {
        QString value;
        if (!readValue(value))
            return false;
        const auto lower = value.toLower();
        if (lower == QStringLiteral("true") || lower == QStringLiteral("1")) {
            out = true;
            return true;
        }
        if (lower == QStringLiteral("false") || lower == QStringLiteral("0")) {
            out = false;
            return true;
        }
        return setInvalid();
    };
    auto parseChildren = [&](const std::function<bool(const QString &)> &handler) -> bool {
        while (true) {
            const auto token = reader.readNext();
            if (reader.hasError())
                return setMalformed();
            if (token == QXmlStreamReader::DTD || token == QXmlStreamReader::EntityReference
                    || token == QXmlStreamReader::ProcessingInstruction)
                return setInvalid();
            if (token == QXmlStreamReader::Characters) {
                if (reader.isCDATA() || !reader.isWhitespace())
                    return setInvalid();
                continue;
            }
            if (token == QXmlStreamReader::Comment)
                continue;
            if (token == QXmlStreamReader::EndElement)
                return true;
            if (token == QXmlStreamReader::StartElement) {
                if (!handler(reader.name().toString()))
                    return false;
                continue;
            }
            return setMalformed();
        }
    };

    QString gateway, dnsSuffix, trustedNetwork, domainName;
    QStringList dns, remoteTs;
    bool registerDns = false;

    const auto parseRoute = [&]() -> bool {
        if (!checkElement())
            return false;
        bool haveAddress = false, havePrefix = false;
        QString address;
        int prefix = -1;
        const std::function<bool(const QString &)> handler = [&](const QString &name) -> bool {
            if (name == QStringLiteral("Address")) {
                if (haveAddress)
                    return setInvalid();
                haveAddress = true;
                QString value;
                if (!readValue(value))
                    return false;
                if (!validIpv4(value))
                    return setInvalid();
                address = value;
                return true;
            }
            if (name == QStringLiteral("PrefixSize")) {
                if (havePrefix)
                    return setInvalid();
                havePrefix = true;
                QString value;
                if (!readValue(value))
                    return false;
                static const QRegularExpression digits(QStringLiteral("\\A[0-9]{1,2}\\z"));
                if (!digits.match(value).hasMatch())
                    return setInvalid();
                bool ok = false;
                const int number = value.toInt(&ok);
                if (!ok || number <= 0 || number > 32)
                    return setInvalid();
                prefix = number;
                return true;
            }
            return setInvalid();
        };
        if (!parseChildren(handler))
            return false;
        if (!haveAddress || !havePrefix || prefix < 0)
            return setInvalid();
        remoteTs.append(address + QLatin1Char('/') + QString::number(prefix));
        return true;
    };

    const auto parseDomainInfo = [&]() -> bool {
        if (!checkElement())
            return false;
        bool haveDomain = false, haveServers = false;
        const std::function<bool(const QString &)> handler = [&](const QString &name) -> bool {
            if (name == QStringLiteral("DomainName")) {
                if (haveDomain)
                    return setInvalid();
                haveDomain = true;
                QString value;
                if (!readValue(value))
                    return false;
                if (!validDomain(value))
                    return setInvalid();
                domainName = value;
                return true;
            }
            if (name == QStringLiteral("DnsServers")) {
                if (haveServers)
                    return setInvalid();
                haveServers = true;
                QString value;
                if (!readValue(value))
                    return false;
                if (value.isEmpty())
                    return setInvalid();
                bool any = false;
                const auto parts = value.split(QLatin1Char(','));
                for (const QString &part : parts) {
                    const auto server = part.trimmed();
                    if (!validIpv4(server))
                        return setInvalid();
                    dns.append(server);
                    any = true;
                }
                return any ? true : setInvalid();
            }
            return setInvalid();
        };
        if (!parseChildren(handler))
            return false;
        return (haveDomain || haveServers) ? true : setInvalid();
    };

    const auto parseAuthentication = [&]() -> bool {
        if (!checkElement())
            return false;
        bool haveMachine = false;
        const std::function<bool(const QString &)> handler = [&](const QString &name) -> bool {
            if (name != QStringLiteral("MachineMethod") || haveMachine)
                return setInvalid();
            haveMachine = true;
            QString value;
            if (!readValue(value))
                return false;
            return value == QStringLiteral("Certificate") ? true : setInvalid();
        };
        return parseChildren(handler) && haveMachine ? true : setInvalid();
    };

    const auto parseCrypto = [&]() -> bool {
        if (!checkElement())
            return false;
        bool haveAuthentication = false, haveCipher = false, havePfs = false;
        bool haveDh = false, haveIntegrity = false, haveEncryption = false;
        const auto exact = [&](bool &seen, const QString &expected) -> bool {
            if (seen)
                return setInvalid();
            QString value;
            if (!readValue(value))
                return false;
            if (value != expected)
                return setInvalid();
            seen = true;
            return true;
        };
        const std::function<bool(const QString &)> handler = [&](const QString &name) -> bool {
            if (name == QStringLiteral("AuthenticationTransformConstants"))
                return exact(haveAuthentication, QStringLiteral("SHA256128"));
            if (name == QStringLiteral("CipherTransformConstants"))
                return exact(haveCipher, QStringLiteral("AES128"));
            if (name == QStringLiteral("PfsGroup"))
                return exact(havePfs, QStringLiteral("PFS2048"));
            if (name == QStringLiteral("DHGroup"))
                return exact(haveDh, QStringLiteral("Group14"));
            if (name == QStringLiteral("IntegrityCheckMethod"))
                return exact(haveIntegrity, QStringLiteral("SHA256"));
            if (name == QStringLiteral("EncryptionMethod"))
                return exact(haveEncryption, QStringLiteral("AES128"));
            return setInvalid();
        };
        if (!parseChildren(handler))
            return false;
        return (haveAuthentication && haveCipher && havePfs && haveDh && haveIntegrity && haveEncryption)
            ? true : setInvalid();
    };

    const auto parseNativeProfile = [&]() -> bool {
        if (!checkElement())
            return false;
        bool haveServers = false, haveProtocol = false, haveAuth = false;
        bool haveRouting = false, haveCrypto = false;
        const std::function<bool(const QString &)> handler = [&](const QString &name) -> bool {
            if (name == QStringLiteral("Servers")) {
                if (haveServers)
                    return setInvalid();
                haveServers = true;
                QString value;
                if (!readValue(value))
                    return false;
                if (!validHost(value))
                    return setInvalid();
                gateway = value;
                return true;
            }
            if (name == QStringLiteral("NativeProtocolType")) {
                if (haveProtocol)
                    return setInvalid();
                haveProtocol = true;
                QString value;
                if (!readValue(value))
                    return false;
                return value == QStringLiteral("IKEv2") ? true : setInvalid();
            }
            if (name == QStringLiteral("Authentication")) {
                if (haveAuth)
                    return setInvalid();
                haveAuth = true;
                return parseAuthentication();
            }
            if (name == QStringLiteral("RoutingPolicyType")) {
                if (haveRouting)
                    return setInvalid();
                haveRouting = true;
                QString value;
                if (!readValue(value))
                    return false;
                return value == QStringLiteral("SplitTunnel") ? true : setInvalid();
            }
            if (name == QStringLiteral("CryptographySuite")) {
                if (haveCrypto)
                    return setInvalid();
                haveCrypto = true;
                return parseCrypto();
            }
            if (name == QStringLiteral("Route"))
                return parseRoute();
            return setInvalid();
        };
        if (!parseChildren(handler))
            return false;
        return (haveServers && haveProtocol && haveAuth && haveRouting && haveCrypto)
            ? true : setInvalid();
    };

    const auto parseRoot = [&]() -> bool {
        if (!checkElement())
            return false;
        bool haveNative = false, haveAlwaysOn = false, haveRegister = false;
        bool haveDeviceTunnel = false, haveDnsSuffix = false, haveRemember = false;
        bool haveTrusted = false, haveDomainInfo = false;
        const std::function<bool(const QString &)> handler = [&](const QString &name) -> bool {
            if (name == QStringLiteral("NativeProfile")) {
                if (haveNative)
                    return setInvalid();
                haveNative = true;
                return parseNativeProfile();
            }
            if (name == QStringLiteral("AlwaysOn")) {
                if (haveAlwaysOn)
                    return setInvalid();
                haveAlwaysOn = true;
                bool ignored = false;
                return readBool(ignored);
            }
            if (name == QStringLiteral("RegisterDNS")) {
                if (haveRegister)
                    return setInvalid();
                haveRegister = true;
                return readBool(registerDns);
            }
            if (name == QStringLiteral("DeviceTunnel")) {
                if (haveDeviceTunnel)
                    return setInvalid();
                haveDeviceTunnel = true;
                bool ignored = false;
                return readBool(ignored);
            }
            if (name == QStringLiteral("DnsSuffix")) {
                if (haveDnsSuffix)
                    return setInvalid();
                haveDnsSuffix = true;
                QString value;
                if (!readValue(value))
                    return false;
                if (!safeText(value, 1024))
                    return setInvalid();
                dnsSuffix = value;
                return true;
            }
            if (name == QStringLiteral("RememberCredentials")) {
                if (haveRemember)
                    return setInvalid();
                haveRemember = true;
                bool ignored = false;
                return readBool(ignored);
            }
            if (name == QStringLiteral("TrustedNetworkDetection")) {
                if (haveTrusted)
                    return setInvalid();
                haveTrusted = true;
                QString value;
                if (!readValue(value))
                    return false;
                if (!safeText(value, 1024))
                    return setInvalid();
                trustedNetwork = value;
                return true;
            }
            if (name == QStringLiteral("DomainNameInformation")) {
                if (haveDomainInfo)
                    return setInvalid();
                haveDomainInfo = true;
                return parseDomainInfo();
            }
            return setInvalid();
        };
        if (!parseChildren(handler))
            return false;
        return haveNative ? true : setInvalid();
    };

    bool sawRoot = false;
    while (true) {
        const auto token = reader.readNext();
        if (reader.hasError())
            return failure(error.isEmpty() ? malformed : error);
        if (token == QXmlStreamReader::DTD || token == QXmlStreamReader::EntityReference
                || token == QXmlStreamReader::ProcessingInstruction)
            return failure(invalid);
        if (token == QXmlStreamReader::StartDocument || token == QXmlStreamReader::Comment)
            continue;
        if (token == QXmlStreamReader::Characters) {
            if (reader.isCDATA() || !reader.isWhitespace())
                return failure(invalid);
            continue;
        }
        if (token == QXmlStreamReader::StartElement) {
            if (sawRoot)
                return failure(invalid);
            sawRoot = true;
            if (reader.name().toString() != QStringLiteral("VPNProfile") || !checkElement())
                return failure(invalid);
            if (!parseRoot())
                return failure(error.isEmpty() ? invalid : error);
            continue;
        }
        if (token == QXmlStreamReader::EndDocument)
            break;
        return failure(malformed);
    }
    if (reader.hasError())
        return failure(error.isEmpty() ? malformed : error);
    if (!sawRoot || !error.isEmpty())
        return failure(error.isEmpty() ? malformed : error);
    if (!remoteTs.isEmpty() && !validImportedSubnets(remoteTs))
        return failure(tr("Split routes must be valid IPv4 subnets and leave part of IPv4 outside the tunnel."));

    QVariantMap result;
    result.insert(QStringLiteral("gateway"), gateway);
    result.insert(QStringLiteral("server_id"), gateway);
    result.insert(QStringLiteral("proposals_ike"), QStringLiteral("aes128-sha256-modp2048"));
    result.insert(QStringLiteral("proposals_esp"), QStringLiteral("aes128-sha256-modp2048"));
    result.insert(QStringLiteral("mode"), QStringLiteral("split"));
    result.insert(QStringLiteral("auth"), QStringLiteral("cert"));
    result.insert(QStringLiteral("always_on"), false);
    result.insert(QStringLiteral("dns"), dns);
    result.insert(QStringLiteral("remote_ts"), remoteTs);
    result.insert(QStringLiteral("dns_suffix"), dnsSuffix);
    result.insert(QStringLiteral("trusted_network"), trustedNetwork);
    result.insert(QStringLiteral("register_dns"), registerDns);
    result.insert(QStringLiteral("domain_name"), domainName);
    return result;
}

void NitiClient::saveVpnProfile(QVariantMap profile, const QString &secret)
{
    if (!secret.isEmpty() || profile.contains("eap_secret")) {
        vpnFailure(tr("This version cannot save a VPN password securely."));
        Q_EMIT vpnSaveFinished(false, {});
        return;
    }
    QString id = profile.value("id").toString();
    if (id.isEmpty())
        id = profile.value("profile_id").toString();
    const bool creating = id.isEmpty();
    if (creating) {
        id = profile.value("name").toString().toLower().replace(QRegularExpression("[^a-z0-9]+"), "-")
                 .remove(QRegularExpression("^-|-$")).left(64);
        if (id.isEmpty())
            id = "vpn";
        for (const auto &row : m_profiles) {
            if (row.toMap().value("id") == id) {
                vpnFailure(tr("A profile with this identifier already exists."));
                Q_EMIT vpnSaveFinished(false, id);
                return;
            }
        }
    }
    QVariantMap payload{{"profile_id", id}};
    for (const auto &key : {"name", "gateway", "server_id", "auth", "local_id", "cert_id", "ca_id",
                            "eap_id", "proposals_ike", "proposals_esp", "mode", "dpd_delay"}) {
        if (!profile.value(key).toString().isEmpty())
            payload[key] = profile.value(key).toString();
    }
    for (const auto &key : {"enabled", "always_on"})
        if (profile.contains(key))
            payload[key] = profile.value(key).toBool();
    for (const auto &key : {"dns", "remote_ts"})
        payload[key] = profile.value(key).toStringList();
    writeProfile("SaveProfile", id, payload, creating);
}

void NitiClient::finishProfileWrite(const QString &error)
{
    ++m_writeRev;
    const auto id = std::exchange(m_pending, {});
    const bool save = std::exchange(m_pendingMethod, {}) == "SaveProfile";
    Q_EMIT vpnBusyChanged();
    if (!error.isEmpty())
        vpnFailure(error);
    if (save)
        Q_EMIT vpnSaveFinished(error.isEmpty(), id);
}

bool NitiClient::isLegacyProfile(const QString &id) const
{
    return m_profilesLoaded && m_legacyLoaded && !m_nonLegacyIds.contains(id)
        && std::any_of(m_legacyProfiles.cbegin(), m_legacyProfiles.cend(),
                       [&id](const QVariant &row) { return row.toMap().value("id") == id; });
}

QString NitiClient::profileActionError(const QString &id, const QString &verb) const
{
    const bool creating = id.isEmpty() && verb == "save";
    const bool managed = m_managedIds.contains(id);
    const bool toggle = verb == "connect" || verb == "disconnect";
    if (vpnBusy() || !m_profilesLoaded || m_profilesPending || !m_profileMethods.contains("list")
            || (!managed && (!m_legacyLoaded || (m_readingLegacy && !toggle)))
            || (managed && toggle && (!m_linksLoaded || m_linksPending)))
        return tr("Profile data is unavailable or a request is pending.");
    const bool legacy = !creating && isLegacyProfile(id);
    if (!creating && (id.isEmpty() || (!managed && !legacy)))
        return notFound;
    if (!legacy && !m_profileMethods.contains(verb))
        return "org.niti.error.NotInstalled";
    if (toggle) {
        bool connected = false;
        for (const auto &item : m_sas) {
            const auto sa = item.toMap();
            if (sa.value("id") != id && !(legacy && sa.value("ike") == "niti-" + id))
                continue;
            const auto state = sa.value("state").toString();
            if (state == "ESTABLISHED")
                connected = true;
            else if (!legacy && state != "Disconnected")
                return unavailable;
        }
        if (connected != (verb == "disconnect"))
            return unavailable;
    }
    return {};
}

QVariantMap NitiClient::vpnActions() const
{
    QVariantMap result;
    if (profileActionError({}, "save").isEmpty())
        result.insert("", QStringList{"save"});
    for (const auto &item : m_profiles) {
        const auto id = item.toMap().value("id").toString();
        if (id.isEmpty())
            continue;
        QStringList actions;
        for (const auto verb : {"connect", "disconnect", "save", "delete"}) {
            if (profileActionError(id, verb).isEmpty())
                actions.append(verb);
        }
        result.insert(id, actions);
    }
    return result;
}

void NitiClient::writeProfile(const QString &method, const QString &id, const QVariantMap &profile, bool creating)
{
    const bool save = method == "SaveProfile";
    const bool toggle = method == "ConnectProfile" || method == "DisconnectProfile";
    const auto verb = method.chopped(7).toLower();
    const auto error = profileActionError(creating ? QString{} : id, verb);
    if (!error.isEmpty()) {
        vpnFailure(error);
        if (save)
            Q_EMIT vpnSaveFinished(false, id);
        return;
    }
    const bool legacy = !creating && isLegacyProfile(id);
    clearVpnError();
    m_pending = id;
    m_pendingMethod = method;
    const auto rev = ++m_writeRev;
    m_operations.remove(id);
    if (m_diagnosticsProfile == id)
        loadVpnDiagnostics({});
    Q_EMIT vpnBusyChanged();
    if (rev != m_writeRev)
        return;
    auto done = [this, id, method, legacy, toggle, rev](const QString &operation, const QString &error) {
        if (rev != m_writeRev)
            return;
        if (error.isEmpty()) {
            if (toggle && !legacy && m_managedIds.contains(id) && !operation.isEmpty()) {
                m_operations.insert(id, operation);
                if (m_diagnosticsProfile == id && m_diagnosticsStatus == "noOperation")
                    loadVpnDiagnostics({});
            }
            if (method == "DeleteProfile" && (legacy || m_managedIds.contains(id))) {
                forgetProfile(id);
                if (!legacy) {
                    reloadProfiles();
                    reloadLinks();
                }
            }
            if (legacy) {
                ++m_legacyRev;
                m_readingLegacy = false;
                reloadLegacy();
            }
        }
        if (rev == m_writeRev)
            finishProfileWrite(error);
    };
    if (legacy) {
        QVariantMap body = profile;
        body.remove("profile_id");
        body["id"] = id;
        run(save ? QStringList{"vpn_" + verb} : QStringList{"vpn_" + verb, id},
            [done](QVariantMap, QString error) { done({}, error); },
            save ? QJsonDocument::fromVariant(body).toJson(QJsonDocument::Compact) : QByteArray{});
        return;
    }
    // SaveProfile can reach the helper before the daemon commits its catalog.
    if (creating)
        m_nonLegacyIds.insert(id);
    m_api->writeProfile(method, save ? QVariant(profile) : QVariant(id), done);
}

void NitiClient::deleteVpnProfile(const QString &id) { writeProfile("DeleteProfile", id); }
void NitiClient::connectVpn(const QString &id) { writeProfile("ConnectProfile", id); }
void NitiClient::disconnectVpn(const QString &id) { writeProfile("DisconnectProfile", id); }

void NitiClient::resetVpnObservation(bool supported)
{
    ++m_observationRev;
    m_observationSupported = supported;
    m_observationStatus.clear();
    Q_EMIT vpnObservationChanged();
}

void NitiClient::setVpnObservationReference(const QString &reference)
{
    if (m_observationReference == reference)
        return;
    m_observationReference = reference;
    resetVpnObservation(m_observationSupported);
}

bool NitiClient::canObserveVpn() const
{
    static const QRegularExpression validReference("\\A[A-Za-z0-9][A-Za-z0-9._-]{0,63}\\z");
    return m_observationSupported && m_observationStatus != "loading"
        && validReference.match(m_observationReference).hasMatch();
}

void NitiClient::observeVpn()
{
    if (!canObserveVpn())
        return;
    const auto rev = ++m_observationRev;
    m_observationStatus = "loading";
    Q_EMIT vpnObservationChanged();
    if (rev != m_observationRev)
        return;
    m_api->observeVpn(m_observationReference, [this, rev](QString snapshot, QString error) {
        if (rev != m_observationRev)
            return;
        if (error == "org.freedesktop.DBus.Error.UnknownMethod") {
            m_observationSupported = false;
            m_observationStatus = "unsupported";
        } else if (error == "org.niti.error.AuthRequired" || error == "org.freedesktop.DBus.Error.AccessDenied")
            m_observationStatus = "denied";
        else if (error == "org.niti.error.InvalidArg")
            m_observationStatus = "invalidReference";
        else if (error == "org.niti.error.Failed")
            m_observationStatus = "ambiguous";
        else if (error.isEmpty() && (snapshot == "Installed" || snapshot == "Absent"))
            m_observationStatus = snapshot;
        else if (error.isEmpty() || error == "org.freedesktop.DBus.Error.InvalidSignature")
            m_observationStatus = "invalidResponse";
        else
            m_observationStatus = "unavailable";
        Q_EMIT vpnObservationChanged();
    });
}

void NitiClient::loadVpnDiagnostics(const QString &id)
{
    const auto rev = ++m_diagRev;
    m_diagnostics.clear();
    m_diagnosticsProfile = id;
    const auto operation = m_operations.value(id);
    const bool managed = m_managedIds.contains(id);
    if (id.isEmpty())
        m_diagnosticsStatus.clear();
    else if (!m_profilesLoaded || m_profilesPending)
        m_diagnosticsStatus = "unavailable";
    else if (managed && operation.isEmpty())
        m_diagnosticsStatus = "noOperation";
    else if (!managed && !isLegacyProfile(id))
        m_diagnosticsStatus = m_legacyLoaded ? "absent" : "unavailable";
    else
        m_diagnosticsStatus = "loading";
    Q_EMIT diagnosticsChanged();
    if (rev != m_diagRev || !vpnDiagnosticsLoading())
        return;
    auto done = [this, rev](QVariantList entries, QString error) {
        if (rev != m_diagRev)
            return;
        if (error.isEmpty()) {
            m_diagnostics = std::move(entries);
            m_diagnosticsStatus = m_diagnostics.isEmpty() ? "empty" : "ready";
        } else if (error == "org.niti.error.AuthRequired" || error == "org.freedesktop.DBus.Error.AccessDenied"
                   || error == "auth_required")
            m_diagnosticsStatus = "denied";
        else if (error == notFound || error == "not_found")
            m_diagnosticsStatus = "absent";
        else
            m_diagnosticsStatus = "unavailable";
        Q_EMIT diagnosticsChanged();
    };
    if (managed) {
        m_api->getEntries(operation, done);
        return;
    }
    run({"vpn_diagnostics", id}, [done](QVariantMap result, QString error) {
        done(result.value("entries").toList(), error);
    });
}
