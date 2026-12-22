#pragma once

#include "nitidbus.h"
#include <QElapsedTimer>
#include <QSet>
#include <QTimer>
#include <QUrl>

class NitiClient : public QObject
{
    Q_OBJECT
    Q_PROPERTY(QVariantMap backendData READ backendData NOTIFY backendDataChanged)
    Q_PROPERTY(QVariantList wifiNetworks READ wifiNetworks NOTIFY wifiNetworksChanged)
    Q_PROPERTY(bool isScanning READ isScanning NOTIFY isScanningChanged)
    Q_PROPERTY(QString statusError READ statusError NOTIFY backendDataChanged)
    Q_PROPERTY(QString bannerMessage READ bannerMessage NOTIFY bannerChanged)
    Q_PROPERTY(bool bannerIsError READ bannerIsError NOTIFY bannerChanged)
    Q_PROPERTY(QVariantMap vpnService READ vpnService NOTIFY vpnChanged)
    Q_PROPERTY(QVariantList vpnProfiles READ vpnProfiles NOTIFY vpnChanged)
    Q_PROPERTY(QVariantMap vpnActions READ vpnActions NOTIFY vpnActionsChanged)
    Q_PROPERTY(bool vpnObservationSupported READ vpnObservationSupported NOTIFY vpnObservationChanged)
    Q_PROPERTY(QString vpnObservationReference READ vpnObservationReference WRITE setVpnObservationReference NOTIFY vpnObservationChanged)
    Q_PROPERTY(bool canObserveVpn READ canObserveVpn NOTIFY vpnObservationChanged)
    Q_PROPERTY(QString vpnObservationStatus READ vpnObservationStatus NOTIFY vpnObservationChanged)
    Q_PROPERTY(QVariantList vpnSas READ vpnSas NOTIFY vpnChanged)
    Q_PROPERTY(QVariantList personalCerts READ personalCerts NOTIFY certificatesChanged)
    Q_PROPERTY(QVariantList caCerts READ caCerts NOTIFY certificatesChanged)
    Q_PROPERTY(bool vpnStatesKnown READ vpnStatesKnown NOTIFY vpnChanged)
    Q_PROPERTY(bool vpnStatusLoaded READ vpnStatusLoaded NOTIFY vpnChanged)
    Q_PROPERTY(bool certificatesLoaded READ certificatesLoaded NOTIFY certificatesChanged)
    Q_PROPERTY(QString vpnError READ vpnError NOTIFY vpnErrorChanged)
    Q_PROPERTY(bool vpnBusy READ vpnBusy NOTIFY vpnBusyChanged)
    Q_PROPERTY(QString pendingProfile READ pendingProfile NOTIFY vpnBusyChanged)
    Q_PROPERTY(QVariantList vpnDiagnostics READ vpnDiagnostics NOTIFY diagnosticsChanged)
    Q_PROPERTY(bool vpnDiagnosticsLoading READ vpnDiagnosticsLoading NOTIFY diagnosticsChanged)
    Q_PROPERTY(QString vpnDiagnosticsStatus READ vpnDiagnosticsStatus NOTIFY diagnosticsChanged)
    Q_PROPERTY(QString diagnosticsProfile READ diagnosticsProfile NOTIFY diagnosticsChanged)

public:
    explicit NitiClient(QObject *parent = nullptr);
    NitiClient(NitiApi *api, const QString &script, QObject *parent = nullptr);

    QVariantMap backendData() const { return m_status; }
    QVariantList wifiNetworks() const { return m_networks; }
    bool isScanning() const { return m_scanning; }
    QString statusError() const { return m_statusError; }
    QString bannerMessage() const { return m_banner; }
    bool bannerIsError() const { return m_failed; }
    QVariantMap vpnService() const { return m_service; }
    QVariantList vpnProfiles() const { return m_profiles; }
    QVariantMap vpnActions() const;
    bool vpnObservationSupported() const { return m_observationSupported; }
    QString vpnObservationReference() const { return m_observationReference; }
    void setVpnObservationReference(const QString &reference);
    bool canObserveVpn() const;
    QString vpnObservationStatus() const { return m_observationStatus; }
    QVariantList vpnSas() const { return m_sas; }
    QVariantList personalCerts() const { return m_personal; }
    QVariantList caCerts() const { return m_ca; }
    bool vpnStatesKnown() const { return m_linksLoaded; }
    bool vpnStatusLoaded() const { return m_profilesLoaded; }
    bool certificatesLoaded() const { return m_certsLoaded; }
    QString vpnError() const { return m_vpnError; }
    bool vpnBusy() const { return !m_pending.isEmpty(); }
    QString pendingProfile() const { return m_pending; }
    QVariantList vpnDiagnostics() const { return m_diagnostics; }
    bool vpnDiagnosticsLoading() const { return m_diagnosticsStatus == "loading"; }
    QString vpnDiagnosticsStatus() const { return m_diagnosticsStatus; }
    QString diagnosticsProfile() const { return m_diagnosticsProfile; }

    Q_INVOKABLE void start();
    Q_INVOKABLE void setMeterVisible(bool visible);
    Q_INVOKABLE void refreshStatus();
    Q_INVOKABLE void scanWifi();
    Q_INVOKABLE void connectWifi(const QString &ssid, const QString &password, const QString &iface);
    Q_INVOKABLE void disconnectWifi(const QString &iface);
    Q_INVOKABLE void setRadio(bool on);
    Q_INVOKABLE void executeLinkAction(const QString &verb, const QString &name,
                                      const QString &binding);
    Q_INVOKABLE void flushDns();
    Q_INVOKABLE void refreshVpn();
    Q_INVOKABLE void observeVpn();
    Q_INVOKABLE void refreshCertificates();
    Q_INVOKABLE QVariantMap importVpnProfile(const QUrl &url);
    Q_INVOKABLE bool validImportedSubnets(const QStringList &subnets) const;
    Q_INVOKABLE void saveVpnProfile(QVariantMap profile, const QString &secret);
    Q_INVOKABLE void deleteVpnProfile(const QString &id);
    Q_INVOKABLE void connectVpn(const QString &id);
    Q_INVOKABLE void disconnectVpn(const QString &id);
    Q_INVOKABLE void loadVpnDiagnostics(const QString &id);
    Q_INVOKABLE void clearVpnError();
    Q_INVOKABLE void clearBanner();

Q_SIGNALS:
    void backendDataChanged();
    void wifiNetworksChanged();
    void isScanningChanged();
    void bannerChanged();
    void vpnChanged();
    void vpnActionsChanged();
    void vpnObservationChanged();
    void certificatesChanged();
    void vpnErrorChanged();
    void vpnBusyChanged();
    void diagnosticsChanged();
    void vpnSaveFinished(bool ok, const QString &id);

private:
    friend class ClientTest;
    using Reply = std::function<void(QVariantMap, QString)>;
    using Adapter = std::function<void(const QStringList &, Reply, const QByteArray &)>;
    struct AdapterCommand {
        QString program;
        QStringList arguments;
    };
    static AdapterCommand adapterCommand(const QStringList &args, const QString &script);
    void run(const QStringList &args, Reply done, QByteArray input = {});
    void action(const QStringList &args, const QByteArray &input = {}, bool radio = false);
    void invalidateStatus();
    void invalidateScan();
    QString wifiInterface() const;
    void banner(const QString &text, bool failed);
    void reconcile();
    void resetVpnObservation(bool supported);
    void reloadProfiles();
    void reloadLinks();
    void reloadLegacy();
    void reloadCertificates();
    void mergeVpn();
    bool isLegacyProfile(const QString &id) const;
    QString profileActionError(const QString &id, const QString &verb) const;
    void forgetProfile(const QString &id);
    void finishProfileWrite(const QString &error);
    void writeProfile(const QString &method, const QString &id, const QVariantMap &profile = {},
                      bool creating = false);
    void vpnFailure(const QString &error);

    QString m_script;
    Adapter m_adapter;
    NitiApi *m_api;
    void sampleTraffic();
    struct Sample { qint64 time, rx, tx; };
    QHash<QString, Sample> m_previous;
    QElapsedTimer m_clock;
    QTimer m_meter, m_refresh, m_legacyRefresh;
    QVariantMap m_status, m_service;
    QVariantList m_networks, m_profiles, m_sas, m_personal, m_ca, m_diagnostics;
    QVariantList m_managed, m_links, m_legacyProfiles, m_legacySas;
    QSet<QString> m_managedIds, m_nonLegacyIds;
    QStringList m_profileMethods;
    bool m_observationSupported = false;
    QString m_observationReference, m_observationStatus;
    quint64 m_observationRev = 0;
    QString m_statusError, m_banner, m_vpnError, m_pending, m_pendingMethod, m_diagnosticsProfile;
    bool m_failed = false, m_scanning = false, m_started = false;
    bool m_reading = false, m_reread = false, m_readingLegacy = false, m_legacyLoaded = false;
    bool m_wifiReady = false, m_actionPending = false, m_radioChanging = false;
    bool m_ownerAvailable = true, m_discovered = false, m_discovering = false, m_profilesPending = false;
    bool m_profilesLoaded = false, m_linksLoaded = false, m_certsLoaded = false;
    bool m_linksPending = false;
    QHash<QString, QString> m_operations;
    QString m_diagnosticsStatus;
    quint64 m_profileRev = 0, m_linkRev = 0, m_certRev = 0, m_diagRev = 0;
    quint64 m_discoveryRev = 0, m_legacyRev = 0, m_writeRev = 0;
    quint64 m_statusRev = 0, m_scanRev = 0, m_actionRev = 0, m_radioRev = 0;
};
