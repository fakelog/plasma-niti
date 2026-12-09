#include "kcm_certificates.h"

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QProcessEnvironment>
#include <QStandardPaths>
#include <QUrl>
#include <QVariantMap>

#include <KLocalizedString>

KCMCertificates::KCMCertificates(QObject *parent, const KPluginMetaData &metaData)
    : KQuickConfigModule(parent, metaData)
{
    setButtons({});
    refresh();
}

QString KCMCertificates::findScriptPath() const
{
    const QString installed = QStandardPaths::locate(QStandardPaths::GenericDataLocation,
        QStringLiteral("plasma/plasmoids/org.kde.plasma.networkmanagement/contents/scripts/backend.py"));
    if (!installed.isEmpty()) {
        return installed;
    }
    const QString devPath = QDir::homePath() + QStringLiteral("/Projects/plasma-niti/package/contents/scripts/backend.py");
    if (QFileInfo::exists(devPath)) {
        return devPath;
    }
    return QStringLiteral("/usr/share/plasma/plasmoids/org.kde.plasma.networkmanagement/contents/scripts/backend.py");
}

void KCMCertificates::runBackend(const QStringList &args,
                                 const QByteArray &stdinBody,
                                 QByteArray secretB64,
                                 std::function<void(const QJsonObject &)> callback)
{
    const QString script = findScriptPath();
    if (!QFileInfo::exists(script)) {
        callback(failureReply(i18n("The Plasma Niti backend script was not found at %1.", script)));
        return;
    }

    auto *proc = new QProcess(this);

    QStringList cmdArgs;
    cmdArgs << script << args;

    // The password travels only in the child's environment: /proc/<pid>/cmdline is world-readable.
    QProcessEnvironment env = QProcessEnvironment::systemEnvironment();
    if (!secretB64.isEmpty()) {
        env.insert(QStringLiteral("NITI_SECRET_B64"), QString::fromLatin1(secretB64));
    }
    proc->setProcessEnvironment(env);
    secretB64.fill('\0');
    secretB64.clear();

    connect(proc, &QProcess::finished, this, [proc, callback](int exitCode, QProcess::ExitStatus status) {
        const QByteArray out = proc->readAllStandardOutput();
        const QByteArray err = proc->readAllStandardError();
        proc->deleteLater();

        QJsonObject reply;
        const QJsonDocument doc = QJsonDocument::fromJson(out);
        if (doc.isObject()) {
            reply = doc.object();
        }
        if (reply.isEmpty()) {
            const QString detail = status == QProcess::CrashExit ? i18n("The backend crashed.")
                                                                 : QString::fromLocal8Bit(err).trimmed();
            reply = failureReply(detail.isEmpty() ? i18n("The backend returned no data (exit code %1).", exitCode) : detail);
        }
        if (callback) {
            callback(reply);
        }
    });

    proc->start(QStringLiteral("python3"), cmdArgs);
    if (!proc->waitForStarted(5000)) {
        proc->deleteLater();
        callback(failureReply(i18n("Could not start the Plasma Niti backend.")));
        return;
    }
    if (!stdinBody.isEmpty()) {
        proc->write(stdinBody);
    }
    proc->closeWriteChannel();
}

void KCMCertificates::beginOperation()
{
    ++m_pending;
    if (m_pending == 1) {
        Q_EMIT busyChanged();
    }
}

void KCMCertificates::endOperation()
{
    --m_pending;
    if (m_pending == 0) {
        Q_EMIT busyChanged();
    }
}

void KCMCertificates::setStatus(const QString &message, bool isError)
{
    m_statusMessage = message;
    m_statusIsError = isError;
    Q_EMIT statusMessageChanged();
}

void KCMCertificates::clearStatus()
{
    if (m_statusMessage.isEmpty()) {
        return;
    }
    m_statusMessage.clear();
    m_statusIsError = false;
    Q_EMIT statusMessageChanged();
}

QString KCMCertificates::errorText(const QJsonObject &reply) const
{
    const QString detail = reply.value(QStringLiteral("detail")).toString();
    if (!detail.isEmpty()) {
        return detail;
    }

    const QString code = reply.value(QStringLiteral("error")).toString();
    if (code == QLatin1String("auth_required")) {
        return i18n("Administrator authorization was required and was not granted. Try again and authenticate.");
    }
    if (code == QLatin1String("not_found")) {
        return i18n("The certificate no longer exists. The list has been refreshed.");
    }
    if (code == QLatin1String("invalid_arg")) {
        return i18n("The request was rejected as invalid.");
    }
    if (code == QLatin1String("failed")) {
        return i18n("The operation failed.");
    }
    return code.isEmpty() ? i18n("The backend reported an unknown error.") : code;
}

QJsonObject KCMCertificates::failureReply(const QString &detail)
{
    return QJsonObject{{QStringLiteral("error"), QStringLiteral("failed")}, {QStringLiteral("detail"), detail}};
}

bool KCMCertificates::handleFailure(const QJsonObject &reply)
{
    const bool isError = reply.contains(QStringLiteral("error")) && !reply.value(QStringLiteral("ok")).toBool();
    if (!isError) {
        return false;
    }
    setStatus(errorText(reply), true);
    if (reply.value(QStringLiteral("error")).toString() == QLatin1String("not_found")) {
        refresh();
    }
    return true;
}

void KCMCertificates::refresh()
{
    beginOperation();
    runBackend({QStringLiteral("certs_list")}, QByteArray(), QByteArray(), [this](const QJsonObject &reply) {
        endOperation();
        if (!handleFailure(reply)) {
            m_personalCertificates = reply.value(QStringLiteral("personal")).toArray().toVariantList();
            m_caCertificates = reply.value(QStringLiteral("ca")).toArray().toVariantList();
            Q_EMIT certificatesChanged();
        }

        beginOperation();
        runBackend({QStringLiteral("trust_list")}, QByteArray(), QByteArray(), [this](const QJsonObject &trustReply) {
            endOperation();
            if (!handleFailure(trustReply)) {
                m_trustAnchors = trustReply.value(QStringLiteral("anchors")).toArray().toVariantList();
                Q_EMIT trustAnchorsChanged();
            }
        });
    });
}

void KCMCertificates::importCertificate(const QUrl &fileUrl, QString password)
{
    const QString path = fileUrl.isLocalFile() ? fileUrl.toLocalFile() : fileUrl.toString();
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly)) {
        setStatus(i18n("Could not read %1: %2", QFileInfo(path).fileName(), file.errorString()), true);
        return;
    }
    const QByteArray content = file.readAll();
    file.close();

    const QJsonObject body{
        {QStringLiteral("filename"), QFileInfo(path).fileName()},
        {QStringLiteral("content_b64"), QString::fromLatin1(content.toBase64())},
        {QStringLiteral("kind"), QStringLiteral("auto")},
    };

    beginOperation();
    const QByteArray secret = password.toUtf8().toBase64();
    password.fill(QChar(u'\0'));
    password.clear();

    runBackend({QStringLiteral("cert_import")},
               QJsonDocument(body).toJson(QJsonDocument::Compact),
               secret,
               [this](const QJsonObject &reply) {
                   endOperation();
                   if (handleFailure(reply)) {
                       return;
                   }
                   const int count = reply.value(QStringLiteral("imported")).toArray().size();
                   setStatus(count > 0 ? i18np("Imported 1 certificate. Review it under Trust before relying on it.",
                                               "Imported %n certificates. Review them under Trust before relying on them.", count)
                                       : i18n("Nothing was imported from the selected file."),
                             count == 0);
                   refresh();
               });
}

void KCMCertificates::deleteCertificate(const QString &id)
{
    beginOperation();
    runBackend({QStringLiteral("cert_delete"), id},
               QByteArray(),
               QByteArray(),
               [this](const QJsonObject &reply) {
                   endOperation();
                   if (handleFailure(reply)) {
                       return;
                   }
                   setStatus(i18n("Certificate deleted."), false);
                   refresh();
               });
}

void KCMCertificates::addToTrust(const QString &id)
{
    beginOperation();
    runBackend({QStringLiteral("trust_add"), id},
               QByteArray(),
               QByteArray(),
               [this](const QJsonObject &reply) {
                   endOperation();
                   if (handleFailure(reply)) {
                       return;
                   }
                   setStatus(i18n("The certificate is now a trusted system anchor."), false);
                   refresh();
               });
}

void KCMCertificates::removeFromTrust(const QString &id)
{
    beginOperation();
    runBackend({QStringLiteral("trust_remove"), id},
               QByteArray(),
               QByteArray(),
               [this](const QJsonObject &reply) {
                   endOperation();
                   if (handleFailure(reply)) {
                       return;
                   }
                   setStatus(i18n("The certificate was removed from the system trust store."), false);
                   refresh();
               });
}

K_PLUGIN_CLASS_WITH_JSON(KCMCertificates, "kcm_certificates.json")
#include "moc_kcm_certificates_h.cpp"
#include "moc_kcm_certificates_cpp.cpp"
