#pragma once

#include <KQuickConfigModule>
#include <KPluginFactory>
#include <QJsonObject>
#include <QJsonArray>
#include <QJsonDocument>
#include <QProcess>
#include <QProcessEnvironment>
#include <QVariantMap>
#include <QTimer>
#include <QStandardPaths>
#include <QDateTime>
#include <functional>

class KCMNetworkmanagement : public KQuickConfigModule
{
    Q_OBJECT
    Q_PROPERTY(QJsonObject backendData READ backendData NOTIFY backendDataChanged)
    Q_PROPERTY(QJsonArray wifiNetworks READ wifiNetworks NOTIFY wifiNetworksChanged)
    Q_PROPERTY(bool isScanning READ isScanning NOTIFY isScanningChanged)
    Q_PROPERTY(QString bannerMessage READ bannerMessage NOTIFY bannerMessageChanged)
    Q_PROPERTY(bool bannerIsError READ bannerIsError NOTIFY bannerIsErrorChanged)
    Q_PROPERTY(QString statusError READ statusError NOTIFY statusErrorChanged)
    Q_PROPERTY(QJsonObject vpnSummary READ vpnSummary NOTIFY vpnSummaryChanged)
    Q_PROPERTY(QJsonObject vpnService READ vpnService NOTIFY vpnServiceChanged)
    Q_PROPERTY(QJsonArray vpnProfiles READ vpnProfiles NOTIFY vpnProfilesChanged)
    Q_PROPERTY(QJsonArray vpnSas READ vpnSas NOTIFY vpnSasChanged)
    Q_PROPERTY(QJsonArray vpnDiagnostics READ vpnDiagnostics NOTIFY vpnDiagnosticsChanged)
    Q_PROPERTY(bool vpnDiagnosticsLoading READ vpnDiagnosticsLoading NOTIFY vpnDiagnosticsLoadingChanged)
    Q_PROPERTY(QJsonArray personalCerts READ personalCerts NOTIFY personalCertsChanged)
    Q_PROPERTY(QJsonArray caCerts READ caCerts NOTIFY caCertsChanged)
    Q_PROPERTY(QString vpnError READ vpnError NOTIFY vpnErrorChanged)
    Q_PROPERTY(QString vpnErrorDetail READ vpnErrorDetail NOTIFY vpnErrorDetailChanged)
    Q_PROPERTY(bool vpnBusy READ vpnBusy NOTIFY vpnBusyChanged)
    Q_PROPERTY(bool vpnStatusLoaded READ vpnStatusLoaded NOTIFY vpnStatusLoadedChanged)
    Q_PROPERTY(bool certificatesLoaded READ certificatesLoaded NOTIFY certificatesLoadedChanged)

public:
    explicit KCMNetworkmanagement(QObject *parent, const KPluginMetaData &metaData);
    ~KCMNetworkmanagement() override;

    QJsonObject backendData() const { return m_backendData; }
    QJsonArray wifiNetworks() const { return m_wifiNetworks; }
    bool isScanning() const { return m_isScanning; }
    QString bannerMessage() const { return m_bannerMessage; }
    bool bannerIsError() const { return m_bannerIsError; }
    QString statusError() const { return m_statusError; }
    QJsonObject vpnSummary() const { return m_vpnSummary; }
    QJsonObject vpnService() const { return m_vpnService; }
    QJsonArray vpnProfiles() const { return m_vpnProfiles; }
    QJsonArray vpnSas() const { return m_vpnSas; }
    QJsonArray vpnDiagnostics() const { return m_vpnDiagnostics; }
    bool vpnDiagnosticsLoading() const { return m_vpnDiagnosticsLoading; }
    QJsonArray personalCerts() const { return m_personalCerts; }
    QJsonArray caCerts() const { return m_caCerts; }
    QString vpnError() const { return m_vpnError; }
    QString vpnErrorDetail() const { return m_vpnErrorDetail; }
    bool vpnBusy() const { return m_vpnBusy; }
    bool vpnStatusLoaded() const { return m_vpnStatusLoaded; }
    bool certificatesLoaded() const { return m_certificatesLoaded; }

    Q_INVOKABLE void refreshStatus();
    Q_INVOKABLE void scanWifi();
    Q_INVOKABLE void connectWifi(const QString &ssid, const QString &password);
    Q_INVOKABLE void disconnectWifi(const QString &iface = QString());
    Q_INVOKABLE void executeLinkAction(const QString &action, const QString &linkName);
    Q_INVOKABLE void flushDns();

    Q_INVOKABLE void refreshVpn();
    Q_INVOKABLE void refreshCertificates();
    Q_INVOKABLE void saveVpnProfile(const QVariantMap &profile, const QString &eapSecret);
    Q_INVOKABLE void deleteVpnProfile(const QString &profileId);
    Q_INVOKABLE void connectVpn(const QString &profileId);
    Q_INVOKABLE void disconnectVpn(const QString &profileId);
    Q_INVOKABLE void loadVpnDiagnostics(const QString &profileId);
    Q_INVOKABLE void clearVpnError();

signals:
    void backendDataChanged();
    void wifiNetworksChanged();
    void isScanningChanged();
    void bannerMessageChanged();
    void bannerIsErrorChanged();
    void statusErrorChanged();
    void vpnSummaryChanged();
    void vpnServiceChanged();
    void vpnProfilesChanged();
    void vpnSasChanged();
    void vpnDiagnosticsChanged();
    void vpnDiagnosticsLoadingChanged();
    void personalCertsChanged();
    void caCertsChanged();
    void vpnErrorChanged();
    void vpnErrorDetailChanged();
    void vpnBusyChanged();
    void vpnStatusLoadedChanged();
    void certificatesLoadedChanged();
    void vpnSaveFinished(bool ok, const QString &profileId);

private:
    void runBackendAsync(const QStringList &args,
                         std::function<void(const QByteArray &stdoutData, const QByteArray &stderrData, int exitCode)> callback,
                         const QByteArray &stdinData = QByteArray(), QString secret = QString());
    QString findScriptPath() const;
    void setBanner(const QString &message, bool isError);
    void setVpnError(const QString &code, const QString &detail);
    void setVpnBusy(bool busy);

    QString m_scriptPath;
    QJsonObject m_backendData;
    QJsonArray m_wifiNetworks;
    bool m_isScanning = false;
    QString m_bannerMessage;
    bool m_bannerIsError = false;
    QString m_statusError;
    QJsonObject m_vpnSummary;
    QJsonObject m_vpnService;
    QJsonArray m_vpnProfiles;
    QJsonArray m_vpnSas;
    QJsonArray m_vpnDiagnostics;
    QString m_vpnDiagnosticsProfile;
    bool m_vpnDiagnosticsLoading = false;
    QJsonArray m_personalCerts;
    QJsonArray m_caCerts;
    QString m_vpnError;
    QString m_vpnErrorDetail;
    bool m_vpnBusy = false;
    bool m_vpnStatusLoaded = false;
    bool m_certificatesLoaded = false;
    QTimer *m_pollTimer;

    struct LinkTraffic {
        qint64 rxBytes = 0;
        qint64 txBytes = 0;
        qint64 timestampMs = 0;
        double rxSpeed = 0;
        double txSpeed = 0;
    };
    QHash<QString, LinkTraffic> m_trafficStats;
};
