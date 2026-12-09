#include "kcm.h"
#include <QFileInfo>
#include <QDir>
#include <KLocalizedString>

namespace {

QJsonObject parseReply(const QByteArray &data)
{
    const QJsonDocument doc = QJsonDocument::fromJson(data);
    return doc.isObject() ? doc.object() : QJsonObject();
}

bool replyOk(const QJsonObject &reply)
{
    if (reply.isEmpty()) {
        return false;
    }
    const QJsonValue ok = reply.value(QLatin1String("ok"));
    if (ok.isBool()) {
        return ok.toBool();
    }
    const QJsonValue success = reply.value(QLatin1String("success"));
    if (success.isBool()) {
        return success.toBool();
    }
    return !reply.contains(QLatin1String("error"));
}

QString replyCode(const QJsonObject &reply)
{
    return reply.value(QLatin1String("error")).toString();
}

QString replyText(const QJsonObject &reply)
{
    const QStringList keys{QStringLiteral("detail"), QStringLiteral("error"), QStringLiteral("message"), QStringLiteral("output")};
    for (const QString &key : keys) {
        const QJsonValue value = reply.value(key);
        if (value.isString() && !value.toString().isEmpty()) {
            return value.toString();
        }
    }
    return QString();
}

QString failureText(const QJsonObject &reply, const QByteArray &out, const QByteArray &err, int exitCode)
{
    const QString text = replyText(reply);
    if (!text.isEmpty()) {
        return text;
    }
    const QString stderrText = QString::fromLocal8Bit(err).trimmed();
    if (!stderrText.isEmpty()) {
        return stderrText;
    }
    const QString stdoutText = QString::fromLocal8Bit(out).trimmed();
    if (!stdoutText.isEmpty()) {
        return stdoutText;
    }
    return i18n("The backend exited with code %1.", exitCode);
}

} // namespace

KCMNetworkmanagement::KCMNetworkmanagement(QObject *parent, const KPluginMetaData &metaData)
    : KQuickConfigModule(parent, metaData)
{
    setButtons({});

    m_scriptPath = findScriptPath();

    m_pollTimer = new QTimer(this);
    m_pollTimer->setInterval(2000);
    connect(m_pollTimer, &QTimer::timeout, this, &KCMNetworkmanagement::refreshStatus);
    m_pollTimer->start();

    refreshStatus();
}

KCMNetworkmanagement::~KCMNetworkmanagement()
{
}

QString KCMNetworkmanagement::findScriptPath() const
{
    QString path = QStandardPaths::locate(QStandardPaths::GenericDataLocation,
        QStringLiteral("plasma/plasmoids/org.kde.plasma.networkmanagement/contents/scripts/backend.py"));
    if (!path.isEmpty() && QFileInfo::exists(path)) {
        return path;
    }
    const QString devPath = QDir::homePath() + QStringLiteral("/Projects/plasma-niti/package/contents/scripts/backend.py");
    if (QFileInfo::exists(devPath)) {
        return devPath;
    }
    return QStringLiteral("/usr/share/plasma/plasmoids/org.kde.plasma.networkmanagement/contents/scripts/backend.py");
}

void KCMNetworkmanagement::runBackendAsync(const QStringList &args,
                                           std::function<void(const QByteArray &, const QByteArray &, int)> callback,
                                           const QByteArray &stdinData, QString secret)
{
    if (m_scriptPath.isEmpty()) {
        m_scriptPath = findScriptPath();
    }

    QProcess *proc = new QProcess(this);
    QStringList cmdArgs;
    cmdArgs << m_scriptPath << args;

    // The secret reaches backend.py only through the environment: argv is world readable.
    const QString secretVariable = QStringLiteral("NITI_SECRET_B64");
    QProcessEnvironment env = QProcessEnvironment::systemEnvironment();
    env.remove(secretVariable);
    if (!secret.isEmpty()) {
        env.insert(secretVariable, QString::fromLatin1(secret.toUtf8().toBase64()));
    }
    secret.clear();
    proc->setProcessEnvironment(env);
    env.remove(secretVariable);

    connect(proc, &QProcess::finished, this, [proc, callback](int exitCode, QProcess::ExitStatus) {
        const QByteArray out = proc->readAllStandardOutput();
        const QByteArray err = proc->readAllStandardError();
        callback(out, err, exitCode);
        proc->deleteLater();
    });
    connect(proc, &QProcess::errorOccurred, this, [proc, callback](QProcess::ProcessError error) {
        if (error != QProcess::FailedToStart) {
            return;
        }
        callback(QByteArray(), QByteArray(), -1);
        proc->deleteLater();
    });

    connect(proc, &QProcess::started, this, [proc, stdinData]() {
        // backend.py reads request bodies from stdin and blocks there until it is closed.
        if (!stdinData.isEmpty()) {
            proc->write(stdinData);
        }
        proc->closeWriteChannel();
    });

    proc->start(QStringLiteral("python3"), cmdArgs);
}

void KCMNetworkmanagement::setBanner(const QString &message, bool isError)
{
    if (m_bannerMessage == message && m_bannerIsError == isError) {
        return;
    }
    m_bannerMessage = message;
    m_bannerIsError = isError;
    Q_EMIT bannerMessageChanged();
    Q_EMIT bannerIsErrorChanged();
}

void KCMNetworkmanagement::setVpnError(const QString &code, const QString &detail)
{
    if (m_vpnError == code && m_vpnErrorDetail == detail) {
        return;
    }
    m_vpnError = code;
    m_vpnErrorDetail = detail;
    Q_EMIT vpnErrorChanged();
    Q_EMIT vpnErrorDetailChanged();
}

void KCMNetworkmanagement::setVpnBusy(bool busy)
{
    if (m_vpnBusy == busy) {
        return;
    }
    m_vpnBusy = busy;
    Q_EMIT vpnBusyChanged();
}

void KCMNetworkmanagement::refreshStatus()
{
    runBackendAsync({QStringLiteral("status")}, [this](const QByteArray &out, const QByteArray &err, int exitCode) {
        const QJsonObject reply = parseReply(out);
        if (exitCode != 0 || !replyOk(reply)) {
            const QString message = failureText(reply, out, err, exitCode);
            if (message != m_statusError) {
                m_statusError = message;
                Q_EMIT statusErrorChanged();
            }
            // A stale summary would keep claiming a tunnel the backend no longer reports.
            if (!m_vpnSummary.isEmpty()) {
                m_vpnSummary = QJsonObject();
                Q_EMIT vpnSummaryChanged();
            }
            return;
        }
        if (!m_statusError.isEmpty()) {
            m_statusError.clear();
            Q_EMIT statusErrorChanged();
        }

        QJsonObject rootObj = reply;
        qint64 now = QDateTime::currentMSecsSinceEpoch();

        if (rootObj.contains(QLatin1String("links")) && rootObj[QLatin1String("links")].isArray()) {
            QJsonArray links = rootObj[QLatin1String("links")].toArray();
            QJsonArray updatedLinks;

            for (const QJsonValue &val : links) {
                QJsonObject l = val.toObject();
                QString name = l[QLatin1String("name")].toString();
                qint64 rx = l[QLatin1String("rx_bytes")].toVariant().toLongLong();
                qint64 tx = l[QLatin1String("tx_bytes")].toVariant().toLongLong();

                double rxSpeed = 0;
                double txSpeed = 0;

                if (m_trafficStats.contains(name)) {
                    const LinkTraffic &prev = m_trafficStats[name];
                    double dt = (now - prev.timestampMs) / 1000.0;
                    if (dt > 0.4 && rx >= prev.rxBytes && tx >= prev.txBytes) {
                        rxSpeed = (rx - prev.rxBytes) / dt;
                        txSpeed = (tx - prev.txBytes) / dt;
                    } else {
                        rxSpeed = prev.rxSpeed;
                        txSpeed = prev.txSpeed;
                    }
                }

                LinkTraffic stats;
                stats.rxBytes = rx;
                stats.txBytes = tx;
                stats.timestampMs = now;
                stats.rxSpeed = rxSpeed;
                stats.txSpeed = txSpeed;
                m_trafficStats[name] = stats;

                l[QLatin1String("rx_speed")] = rxSpeed;
                l[QLatin1String("tx_speed")] = txSpeed;
                updatedLinks.append(l);
            }
            rootObj[QLatin1String("links")] = updatedLinks;
        }

        m_backendData = rootObj;
        Q_EMIT backendDataChanged();

        // `status` carries the documented vpn summary, which needs no extra privileged call.
        const QJsonObject vpnSummary = rootObj.value(QLatin1String("vpn")).toObject();
        if (m_vpnSummary != vpnSummary) {
            m_vpnSummary = vpnSummary;
            Q_EMIT vpnSummaryChanged();
        }
    });
}

void KCMNetworkmanagement::scanWifi()
{
    m_isScanning = true;
    Q_EMIT isScanningChanged();

    runBackendAsync({QStringLiteral("wifi_scan")}, [this](const QByteArray &out, const QByteArray &err, int exitCode) {
        m_isScanning = false;
        Q_EMIT isScanningChanged();

        const QJsonObject reply = parseReply(out);
        if (replyOk(reply)) {
            m_wifiNetworks = reply.value(QLatin1String("networks")).toArray();
            Q_EMIT wifiNetworksChanged();
        } else {
            setBanner(failureText(reply, out, err, exitCode), true);
        }
    });
}

void KCMNetworkmanagement::connectWifi(const QString &ssid, const QString &password)
{
    setBanner(i18n("Connecting to %1…", ssid), false);

    runBackendAsync({QStringLiteral("wifi_connect"), ssid}, [this](const QByteArray &out, const QByteArray &err, int exitCode) {
        const QJsonObject reply = parseReply(out);
        if (reply.isEmpty()) {
            setBanner(failureText(reply, out, err, exitCode), true);
        } else {
            const QString message = reply.value(QLatin1String("message")).toString();
            setBanner(message.isEmpty() ? failureText(reply, out, err, exitCode) : message, !replyOk(reply));
        }
        refreshStatus();
    }, QByteArray(), password);
}

void KCMNetworkmanagement::disconnectWifi(const QString &iface)
{
    QStringList args{QStringLiteral("wifi_disconnect")};
    if (!iface.isEmpty()) {
        args << iface;
    }
    runBackendAsync(args, [this](const QByteArray &out, const QByteArray &err, int exitCode) {
        const QJsonObject reply = parseReply(out);
        if (!replyOk(reply)) {
            setBanner(failureText(reply, out, err, exitCode), true);
        } else {
            setBanner(QString(), false);
        }
        refreshStatus();
    });
}

void KCMNetworkmanagement::executeLinkAction(const QString &action, const QString &linkName)
{
    runBackendAsync({QStringLiteral("link_action"), action, linkName}, [this](const QByteArray &out, const QByteArray &err, int exitCode) {
        const QJsonObject reply = parseReply(out);
        if (!replyOk(reply)) {
            setBanner(failureText(reply, out, err, exitCode), true);
        } else {
            setBanner(QString(), false);
        }
        refreshStatus();
    });
}

void KCMNetworkmanagement::flushDns()
{
    setBanner(i18n("Flushing DNS resolver cache…"), false);

    runBackendAsync({QStringLiteral("flush_dns")}, [this](const QByteArray &out, const QByteArray &err, int exitCode) {
        const QJsonObject reply = parseReply(out);
        const QString message = reply.value(QLatin1String("message")).toString();
        if (!replyOk(reply)) {
            setBanner(failureText(reply, out, err, exitCode), true);
        } else {
            setBanner(message.isEmpty() ? i18n("DNS resolver cache flushed.") : message, false);
        }
    });
}

void KCMNetworkmanagement::refreshVpn()
{
    runBackendAsync({QStringLiteral("vpn_status")}, [this](const QByteArray &out, const QByteArray &err, int exitCode) {
        const QJsonObject reply = parseReply(out);
        if (!replyOk(reply)) {
            // Without a fresh answer no session may be presented as established.
            if (!m_vpnSas.isEmpty()) {
                m_vpnSas = QJsonArray();
                Q_EMIT vpnSasChanged();
            }
            setVpnError(reply.isEmpty() ? QStringLiteral("failed") : replyCode(reply),
                        failureText(reply, out, err, exitCode));
            return;
        }
        const QJsonObject service = reply.value(QLatin1String("service")).toObject();
        if (m_vpnService != service) {
            m_vpnService = service;
            Q_EMIT vpnServiceChanged();
        }

        const QJsonArray profiles = reply.value(QLatin1String("profiles")).toArray();
        if (m_vpnProfiles != profiles) {
            m_vpnProfiles = profiles;
            Q_EMIT vpnProfilesChanged();
        }

        const QJsonArray sas = reply.value(QLatin1String("sas")).toArray();
        if (m_vpnSas != sas) {
            m_vpnSas = sas;
            Q_EMIT vpnSasChanged();
        }
        if (!m_vpnStatusLoaded) {
            m_vpnStatusLoaded = true;
            Q_EMIT vpnStatusLoadedChanged();
        }
    });
}

void KCMNetworkmanagement::refreshCertificates()
{
    runBackendAsync({QStringLiteral("certs_list")}, [this](const QByteArray &out, const QByteArray &err, int exitCode) {
        const QJsonObject reply = parseReply(out);
        if (!replyOk(reply)) {
            setVpnError(reply.isEmpty() ? QStringLiteral("failed") : replyCode(reply),
                        failureText(reply, out, err, exitCode));
            return;
        }

        const QJsonArray personal = reply.value(QLatin1String("personal")).toArray();
        if (m_personalCerts != personal) {
            m_personalCerts = personal;
            Q_EMIT personalCertsChanged();
        }

        const QJsonArray ca = reply.value(QLatin1String("ca")).toArray();
        if (m_caCerts != ca) {
            m_caCerts = ca;
            Q_EMIT caCertsChanged();
        }
        if (!m_certificatesLoaded) {
            m_certificatesLoaded = true;
            Q_EMIT certificatesLoadedChanged();
        }
    });
}

void KCMNetworkmanagement::saveVpnProfile(const QVariantMap &profile, const QString &eapSecret)
{
    QJsonObject body;
    for (auto it = profile.constBegin(); it != profile.constEnd(); ++it) {
        const QString key = it.key();
        if (key == QLatin1String("eap_secret")) {
            continue;
        }
        const QVariant value = it.value();
        if (value.typeId() == QMetaType::QString) {
            // Empty strings would defeat the helper defaults (proposals, DPD, mode).
            if (!value.toString().isEmpty()) {
                body.insert(key, value.toString());
            }
        } else if (value.typeId() == QMetaType::QStringList) {
            body.insert(key, QJsonArray::fromStringList(value.toStringList()));
        } else if (value.typeId() == QMetaType::QVariantList) {
            const QVariantList list = value.toList();
            QJsonArray array;
            for (const QVariant &item : list) {
                array.append(item.toString());
            }
            body.insert(key, array);
        } else if (value.isValid()) {
            body.insert(key, QJsonValue::fromVariant(value));
        }
    }

    setVpnBusy(true);
    runBackendAsync({QStringLiteral("vpn_save")}, [this](const QByteArray &out, const QByteArray &err, int exitCode) {
        setVpnBusy(false);

        const QJsonObject reply = parseReply(out);
        if (!replyOk(reply)) {
            // The editor stays open with this message, so no refresh may clear it.
            setVpnError(reply.isEmpty() ? QStringLiteral("failed") : replyCode(reply),
                        failureText(reply, out, err, exitCode));
            Q_EMIT vpnSaveFinished(false, QString());
            return;
        }
        setVpnError(QString(), QString());
        Q_EMIT vpnSaveFinished(true, reply.value(QLatin1String("id")).toString());
        refreshStatus();
        refreshVpn();
    }, QJsonDocument(body).toJson(QJsonDocument::Compact), eapSecret);
}

void KCMNetworkmanagement::deleteVpnProfile(const QString &profileId)
{
    if (profileId.isEmpty()) {
        return;
    }
    setVpnBusy(true);
    runBackendAsync({QStringLiteral("vpn_delete"), profileId}, [this, profileId](const QByteArray &out, const QByteArray &err, int exitCode) {
        setVpnBusy(false);

        const QJsonObject reply = parseReply(out);
        if (!replyOk(reply)) {
            setVpnError(reply.isEmpty() ? QStringLiteral("failed") : replyCode(reply),
                        failureText(reply, out, err, exitCode));
            return;
        }
        setVpnError(QString(), QString());
        if (m_vpnDiagnosticsProfile == profileId) {
            loadVpnDiagnostics(QString());
        }
        refreshStatus();
        refreshVpn();
    });
}

void KCMNetworkmanagement::connectVpn(const QString &profileId)
{
    if (profileId.isEmpty()) {
        return;
    }
    setVpnBusy(true);
    runBackendAsync({QStringLiteral("vpn_connect"), profileId}, [this](const QByteArray &out, const QByteArray &err, int exitCode) {
        setVpnBusy(false);

        const QJsonObject reply = parseReply(out);
        if (!replyOk(reply)) {
            setVpnError(reply.isEmpty() ? QStringLiteral("failed") : replyCode(reply),
                        failureText(reply, out, err, exitCode));
            return;
        }
        setVpnError(QString(), QString());
        refreshStatus();
        refreshVpn();
    });
}

void KCMNetworkmanagement::disconnectVpn(const QString &profileId)
{
    if (profileId.isEmpty()) {
        return;
    }
    setVpnBusy(true);
    runBackendAsync({QStringLiteral("vpn_disconnect"), profileId}, [this](const QByteArray &out, const QByteArray &err, int exitCode) {
        setVpnBusy(false);

        const QJsonObject reply = parseReply(out);
        if (!replyOk(reply)) {
            setVpnError(reply.isEmpty() ? QStringLiteral("failed") : replyCode(reply),
                        failureText(reply, out, err, exitCode));
            return;
        }
        setVpnError(QString(), QString());
        refreshStatus();
        refreshVpn();
    });
}

void KCMNetworkmanagement::loadVpnDiagnostics(const QString &profileId)
{
    if (profileId.isEmpty()) {
        m_vpnDiagnosticsProfile.clear();
        m_vpnDiagnostics = QJsonArray();
        Q_EMIT vpnDiagnosticsChanged();
        if (m_vpnDiagnosticsLoading) {
            m_vpnDiagnosticsLoading = false;
            Q_EMIT vpnDiagnosticsLoadingChanged();
        }
        return;
    }

    if (m_vpnDiagnosticsProfile != profileId) {
        m_vpnDiagnosticsProfile = profileId;
        m_vpnDiagnostics = QJsonArray();
        Q_EMIT vpnDiagnosticsChanged();
    }

    m_vpnDiagnosticsLoading = true;
    Q_EMIT vpnDiagnosticsLoadingChanged();

    runBackendAsync({QStringLiteral("vpn_diagnostics"), profileId}, [this, profileId](const QByteArray &out, const QByteArray &err, int exitCode) {
        if (m_vpnDiagnosticsProfile != profileId) {
            return;
        }
        m_vpnDiagnosticsLoading = false;
        Q_EMIT vpnDiagnosticsLoadingChanged();

        const QJsonObject reply = parseReply(out);
        if (!replyOk(reply)) {
            m_vpnDiagnostics = QJsonArray();
            Q_EMIT vpnDiagnosticsChanged();
            setVpnError(reply.isEmpty() ? QStringLiteral("failed") : replyCode(reply),
                        failureText(reply, out, err, exitCode));
            return;
        }
        m_vpnDiagnostics = reply.value(QLatin1String("entries")).toArray();
        Q_EMIT vpnDiagnosticsChanged();
    });
}

void KCMNetworkmanagement::clearVpnError()
{
    setVpnError(QString(), QString());
}

K_PLUGIN_CLASS_WITH_JSON(KCMNetworkmanagement, "kcm_networkmanagement.json")
#include "moc_kcm_h.cpp"
#include "moc_kcm_cpp.cpp"
