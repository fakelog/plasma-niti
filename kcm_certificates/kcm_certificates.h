#pragma once

#include <KQuickConfigModule>
#include <KPluginFactory>
#include <QJsonObject>
#include <QProcess>
#include <QVariantList>
#include <functional>

class KCMCertificates : public KQuickConfigModule
{
    Q_OBJECT
    Q_PROPERTY(QVariantList personalCertificates READ personalCertificates NOTIFY certificatesChanged)
    Q_PROPERTY(QVariantList caCertificates READ caCertificates NOTIFY certificatesChanged)
    Q_PROPERTY(QVariantList trustAnchors READ trustAnchors NOTIFY trustAnchorsChanged)
    Q_PROPERTY(bool busy READ isBusy NOTIFY busyChanged)
    Q_PROPERTY(QString statusMessage READ statusMessage NOTIFY statusMessageChanged)
    Q_PROPERTY(bool statusIsError READ statusIsError NOTIFY statusMessageChanged)

public:
    explicit KCMCertificates(QObject *parent, const KPluginMetaData &metaData);

    QVariantList personalCertificates() const { return m_personalCertificates; }
    QVariantList caCertificates() const { return m_caCertificates; }
    QVariantList trustAnchors() const { return m_trustAnchors; }
    bool isBusy() const { return m_pending > 0; }
    QString statusMessage() const { return m_statusMessage; }
    bool statusIsError() const { return m_statusIsError; }

    Q_INVOKABLE void refresh();
    Q_INVOKABLE void importCertificate(const QUrl &fileUrl, QString password);
    Q_INVOKABLE void deleteCertificate(const QString &id);
    Q_INVOKABLE void addToTrust(const QString &id);
    Q_INVOKABLE void removeFromTrust(const QString &id);
    Q_INVOKABLE void clearStatus();

Q_SIGNALS:
    void certificatesChanged();
    void trustAnchorsChanged();
    void busyChanged();
    void statusMessageChanged();

private:
    void runBackend(const QStringList &args,
                    const QByteArray &stdinBody,
                    QByteArray secretB64,
                    std::function<void(const QJsonObject &)> callback);
    QString findScriptPath() const;
    bool handleFailure(const QJsonObject &reply);
    static QJsonObject failureReply(const QString &detail);
    QString errorText(const QJsonObject &reply) const;
    void setStatus(const QString &message, bool isError);
    void beginOperation();
    void endOperation();

    QVariantList m_personalCertificates;
    QVariantList m_caCertificates;
    QVariantList m_trustAnchors;
    QString m_statusMessage;
    bool m_statusIsError = false;
    int m_pending = 0;
};
