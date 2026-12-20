#include "niticlient.h"
#include <QDBusArgument>
#include <QDBusMetaType>
#include <QDBusObjectPath>
#include <QDBusVirtualObject>
#include <QDir>
#include <QFileInfo>
#include <QMap>
#include <QRegularExpression>
#include <QSignalSpy>
#include <QTest>
#include <utility>

const QString service = "org.niti.v1";
const QString path = "/org/niti/v1";
const QStringList profileMethods{"list", "get", "save", "delete", "connect", "disconnect"};
const QVariantMap declared{{"profiles", profileMethods}, {"links", QStringList{"vpn-profile"}},
                           {"lifecycle", QStringList{"Connected", "Disconnected"}}};
const QVariantMap vpnSnapshot{{"service", QVariantMap{{"installed", true}}},
    {"profiles", QVariantList{QVariantMap{{"id", "office"}}, QVariantMap{{"id", "legacy"}}}},
    {"sas", QVariantList{QVariantMap{{"id", "office"}, {"state", "ESTABLISHED"}}}}};
const QVariantMap networkSnapshot{{"links", QVariantList{}},
    {"wifi", QVariantMap{{"interface", "test-wlan"}, {"available", true}}}};

class Daemon final : public QDBusVirtualObject
{
public:
    int versions = 0, capabilities = 0, profiles = 0, links = 0, writes = 0;
    bool deny = false, connected = false;
    QVariantMap implemented = declared;
    bool holdCapabilities = false;
    QList<QDBusMessage> delayed;
    QVariant observationCapability, observationResult = QStringLiteral("Installed");
    QString observationError;
    QStringList observations;
    bool holdObservation = false;
    QString profileId = "office";
    QString credentialPrefix = "id-";
    QVariantMap lastWrite;
    QString operation, initiator, diagnosticsError;
    bool mismatch = false;
    int diagnostics = 0;
    QList<QVariantMap> entries;
    QString introspect(const QString &) const override { return {}; }
    bool handleMessage(const QDBusMessage &msg, const QDBusConnection &bus) override
    {
        QList<QVariantMap> rows;
        if (msg.interface() == service + ".Connection" && msg.member() == "GetVersion") {
            ++versions;
            return bus.send(msg.createReply(QVariant::fromValue(QVariantMap{
                {"api", service}, {"provider_contract", "org.niti.provider.v1"}, {"milestone", "M1"}})));
        } else if (msg.interface() == service + ".Connection" && msg.member() == "GetCapabilities") {
            ++capabilities;
            QVariantMap fields{{"declared", declared}, {"implemented", implemented}};
            if (observationCapability.isValid())
                fields.insert("vpn_observation", observationCapability);
            const auto reply = msg.createReply(QVariant::fromValue(fields));
            if (holdCapabilities) {
                msg.setDelayedReply(true);
                delayed.append(reply);
                return true;
            }
            return bus.send(reply);
        } else if (msg.interface() == service + ".Profile" && msg.member() == "ObserveVpn") {
            if (msg.signature() != "s")
                return bus.send(msg.createErrorReply("org.niti.error.InvalidArg", "wrong signature"));
            observations.append(msg.arguments().first().toString());
            const auto reply = observationError.isEmpty()
                ? msg.createReply(observationResult)
                : msg.createErrorReply(observationError, "private fixture detail");
            if (holdObservation) {
                msg.setDelayedReply(true);
                delayed.append(reply);
                return true;
            }
            return bus.send(reply);
        } else if (msg.interface() == service + ".Profile" && msg.member() == "ListProfiles") {
            ++profiles;
            if (!profileId.isEmpty())
                rows.append(QVariantMap{{"profile_id", profileId}, {"name", "Office"}, {"enabled", true}});
        } else if (msg.interface() == service + ".Connection" && msg.member() == "ListLinks") {
            ++links;
            if (!profileId.isEmpty())
                rows.append(QVariantMap{{"link_name", profileId}, {"type", "vpn-profile"},
                            {"profile_id", profileId}, {"state", connected ? "Connected" : "Disconnected"}});
        } else if (msg.interface() == service + ".Credential" && msg.member() == "ListCredentials") {
            auto kind = msg.arguments().first().toString();
            rows.append(QVariantMap{{"credential_id", credentialPrefix + kind}, {"kind", kind}});
        } else if (msg.interface() == service + ".Profile" &&
                   (msg.signature() == "a{sv}s" || msg.signature() == "ss")) {
            ++writes;
            if (msg.member() == "SaveProfile")
                lastWrite = qdbus_cast<QVariantMap>(msg.arguments().first());
            if (deny)
                return bus.send(msg.createErrorReply("org.niti.error.AuthRequired", "refused"));
            initiator = msg.service();
            operation = msg.arguments().last().toString();
            return bus.send(msg.createReply(QVariant::fromValue(
                QVariantMap{{"operation_id", mismatch ? QString("other") : operation}})));
        } else if (msg.interface() == service + ".Diagnostics" && msg.member() == "GetEntries") {
            ++diagnostics;
            if (msg.signature() != "su" || !msg.arguments().last().toUInt()
                    || initiator.isEmpty() || msg.service() != initiator || operation.isEmpty()
                    || msg.arguments().first().toString() != operation)
                return bus.send(msg.createErrorReply("org.niti.error.InvalidArg", "wrong request"));
            if (!diagnosticsError.isEmpty())
                return bus.send(msg.createErrorReply(diagnosticsError, "provider detail"));
            rows = entries;
        } else {
            return false;
        }
        return bus.send(msg.createReply(QVariant::fromValue(rows)));
    }
};

class Stub final : public NitiApi
{
public:
    int discoveries = 0, profiles = 0, links = 0, credentials = 0, writes = 0;
    bool connected = false, hasProfile = true, delayProfiles = false, delayWrites = false, delayReads = false;
    bool delayDiscovery = false;
    Discovery completeDiscovery;
    Rows completeRead, completeLinks, completePersonal, completeCa;
    Rows completeDiagnostics;
    QString requestedOperation;
    Result completeWrite;
    QVariantMap saved;

    void discover(Discovery done) override
    {
        ++discoveries;
        if (delayDiscovery)
            completeDiscovery = std::move(done);
        else
            done({profileMethods}, {});
    }
    void observeVpn(const QString &, Result) override
    {
        QFAIL("Unexpected observation request");
    }
    void listProfiles(Rows done) override
    {
        ++profiles;
        if (delayProfiles)
            completeRead = done;
        else {
            QVariantList rows;
            if (hasProfile)
                rows.append(QVariantMap{{"id", "office"}});
            done(rows, {});
        }
    }
    void listLinks(Rows done) override
    {
        ++links;
        if (delayReads) {
            completeLinks = done;
            return;
        }
        done({QVariantMap{{"type", "vpn-profile"}, {"profile_id", "office"},
                          {"state", connected ? "Connected" : "Disconnected"}}}, {});
    }
    void listCredentials(const QString &kind, Rows done) override
    {
        ++credentials;
        if (delayReads) {
            (kind == "ca" ? completeCa : completePersonal) = done;
            return;
        }
        done({QVariantMap{{"id", "id-" + kind}}}, {});
    }
    void writeProfile(const QString &method, const QVariant &payload, Result done) override
    {
        ++writes;
        saved = payload.toMap();
        if (delayWrites)
            completeWrite = done;
        else
            done(QString::number(writes), method == "DeleteProfile" ? "org.niti.error.AuthRequired" : QString{});
    }
    void getEntries(const QString &operation, Rows done) override
    {
        requestedOperation = operation;
        completeDiagnostics = std::move(done);
    }
};

class ClientTest : public QObject
{
    Q_OBJECT
    static QByteArray privateBusAddress()
    {
        const auto address = qgetenv("DBUS_SESSION_BUS_ADDRESS");
        const auto dir = qEnvironmentVariable("M2_TEST_DIR");
        if (!dir.startsWith("/tmp/") || QDir::cleanPath(dir) != dir
                || !QRegularExpression("\\A/tmp/[A-Za-z0-9._/-]+\\z").match(dir).hasMatch())
            return {};
        const auto expected = "unix:path=" + dir.toUtf8() + "/bus";
        const auto suffix = address.mid(expected.size());
        if (!address.startsWith(expected)
                || (!suffix.isEmpty() && !QRegularExpression("\\A,guid=[0-9a-fA-F]{32}\\z")
                        .match(QString::fromLatin1(suffix)).hasMatch()))
            return {};
        QString prefix;
        for (const auto &part : dir.split('/', Qt::SkipEmptyParts)) {
            prefix += "/" + part;
            const QFileInfo entry(prefix);
            if (entry.isSymLink() || !entry.isDir())
                return {};
        }
        return QFileInfo(dir + "/bus").isSymLink() ? QByteArray{} : address;
    }

private Q_SLOTS:
    void networkAdapterRouting()
    {
        const QList<QStringList> requests{
            {"network_status"},
            {"wifi_scan", "test-wlan"},
            {"wifi_connect", "Lab guest", "test-wlan", "--stdin"},
            {"wifi_disconnect", "test-wlan"},
            {"wifi_radio", "off", ""},
            {"link_action", "renew", "test-eth", R"({"iface":"test-eth","owner":"networkd"})"},
            {"flush_dns"},
            {"service_action", "reload"},
        };
        for (const auto &args : requests) {
            for (const auto &script : QStringList{"", "backend.py"}) {
                const auto route = NitiClient::adapterCommand(args, script);
                QCOMPARE(route.program, QString("/usr/lib/niti/niti-network"));
                QCOMPARE(route.arguments, args);
            }
        }
    }

    void pythonAdapterRouting()
    {
        const QList<QStringList> requests{
            {"vpn_status"},
            {"vpn_save"},
            {"vpn_delete", "office"},
            {"vpn_connect", "office"},
            {"vpn_disconnect", "office"},
            {"vpn_diagnostics", "office"},
            {"open_settings", "kcm_networkmanagement"},
        };
        for (const auto &args : requests) {
            const auto route = NitiClient::adapterCommand(args, "backend.py");
            QCOMPARE(route.program, QString("python3"));
            QCOMPARE(route.arguments, QStringList{"backend.py"} + args);
            QVERIFY(NitiClient::adapterCommand(args, {}).program.isEmpty());
        }
    }

    void unknownAdapterCommandHasNoFallback()
    {
        QVERIFY(NitiClient::adapterCommand({}, "backend.py").program.isEmpty());
        QVERIFY(NitiClient::adapterCommand({"wifi_unknown"}, "backend.py").program.isEmpty());
        QVERIFY(NitiClient::adapterCommand({"vpn_unknown"}, "backend.py").program.isEmpty());
    }

    void wifiAssociationErrors()
    {
        NitiClient client(new Stub, {});
        QString error;
        client.m_adapter = [&](const QStringList &args, NitiClient::Reply done, const QByteArray &) {
            if (args.first() == "wifi_connect")
                done({}, error);
            else if (args.first() == "network_status")
                done(networkSnapshot, {});
            else
                QFAIL("Unexpected fallback after association");
        };
        error = "ip_configuration_timeout";
        client.connectWifi("Lab", {}, "test-wlan");
        QVERIFY(client.bannerIsError());
        QVERIFY(client.bannerMessage().contains("IPv4"));
        QVERIFY(client.bannerMessage().contains("timed out"));
        error = "ip_configuration_failed";
        client.connectWifi("Lab", {}, "test-wlan");
        QVERIFY(client.bannerMessage().contains("IP configuration failed"));
        error = "dhcp_unconfirmed";
        client.connectWifi("Lab", {}, "test-wlan");
        QVERIFY(client.bannerIsError());
        QVERIFY(client.bannerMessage().contains("DHCPv4 lease could not be confirmed"));
        error = "dhcp_status_unavailable";
        client.connectWifi("Lab", {}, "test-wlan");
        QVERIFY(client.bannerMessage().contains("did not report DHCPv4 status"));
    }

    void profileActions()
    {
        auto *api = new Stub;
        NitiClient client(api, {});
        client.m_adapter = [](const QStringList &args, NitiClient::Reply done, const QByteArray &) {
            if (args.first() == "network_status")
                done(networkSnapshot, {});
            else if (args.first() == "vpn_status")
                done(vpnSnapshot, {});
            else
                QFAIL("Unexpected transitional adapter request");
        };
        client.start();
        const auto actions = [&] { return client.property("vpnActions").toMap(); };
        const auto office = [&] { return actions().value("office").toStringList(); };
        client.disconnectVpn("office");
        QCOMPARE(api->writes, 0);
        QVERIFY(office().contains("connect"));
        QVERIFY(!office().contains("disconnect"));
        QVERIFY(actions().value("").toStringList().contains("save"));
        api->delayReads = true;
        Q_EMIT api->linksChanged();
        QVERIFY(!office().contains("connect"));
        client.connectVpn("office");
        QCOMPARE(api->writes, 0);
        const auto state = [&](const QString &value) {
            api->completeLinks({QVariantMap{{"type", "vpn-profile"}, {"profile_id", "office"}, {"state", value}}}, {});
        };
        state("Connecting");
        QVERIFY(!office().contains("connect") && !office().contains("disconnect"));
        client.connectVpn("office");
        QCOMPARE(api->writes, 0);
        Q_EMIT api->linksChanged();
        api->completeLinks({}, "org.niti.error.Failed");
        QVERIFY(!office().contains("connect") && !office().contains("disconnect"));
        QVERIFY(actions().value("legacy").toStringList().contains("connect"));
        Q_EMIT api->linksChanged();
        state("Connected");
        QVERIFY(!office().contains("connect") && office().contains("disconnect"));
        api->delayWrites = true;
        client.disconnectVpn("office");
        QVERIFY(client.vpnBusy());
        QVERIFY(office().isEmpty() && actions().value("").toStringList().isEmpty());
        client.deleteVpnProfile("office");
        QCOMPARE(api->writes, 1);
        api->completeWrite("operation", {});
        QVERIFY(office().contains("delete"));
        api->delayProfiles = true;
        Q_EMIT api->profilesChanged();
        QVERIFY(office().isEmpty());
    }

    void injectedContract()
    {
        auto *api = new Stub;
        NitiClient client(api, {});
        QStringList adapterCalls;
        QHash<QString, QList<NitiClient::Reply>> replies;
        client.m_adapter = [&](const QStringList &args, NitiClient::Reply done, const QByteArray &) {
            adapterCalls.append(args.first());
            replies[args.first()].append(std::move(done));
        };
        api->delayDiscovery = true;
        client.start();
        client.refreshVpn();
        client.refreshCertificates();
        QCOMPARE(api->discoveries, 1);
        QVERIFY(api->completeDiscovery);
        std::exchange(api->completeDiscovery, {})({}, "org.niti.error.Failed");
        QCOMPARE(client.vpnError(), "org.niti.error.Failed");
        QVERIFY(!client.vpnStatusLoaded() && !client.certificatesLoaded());
        Q_EMIT api->credentialsChanged();
        QCOMPARE(api->discoveries, 1);
        client.refreshCertificates();
        client.refreshVpn();
        QCOMPARE(api->discoveries, 2);
        QVERIFY(api->completeDiscovery);
        api->delayDiscovery = false;
        std::exchange(api->completeDiscovery, {})({profileMethods}, {});
        QVERIFY(client.vpnError().isEmpty());
        QVERIFY(client.vpnStatusLoaded() && client.certificatesLoaded());
        QCOMPARE(replies["network_status"].size(), 1);
        replies["network_status"].takeFirst()(networkSnapshot, {});
        QCOMPARE(replies["vpn_status"].size(), 1);
        replies["vpn_status"].takeFirst()(vpnSnapshot, {});
        QCOMPARE(client.vpnProfiles().size(), 2);
        QCOMPARE(client.vpnSas().size(), 1);
        QCOMPARE(client.vpnSas().value(0).toMap()["state"].toString(), "Disconnected");
        api->connected = true;
        Q_EMIT api->linksChanged();
        QCOMPARE(client.vpnSas().value(0).toMap()["state"].toString(), "ESTABLISHED");
        QCOMPARE(api->links, 2);
        QCOMPARE(api->profiles, 1);
        QCOMPARE(client.caCerts().first().toMap()["id"].toString(), "id-ca");
        QCOMPARE(client.personalCerts().first().toMap()["id"].toString(), "id-personal");
        const auto callsBeforeDenial = adapterCalls;
        client.deleteVpnProfile("office");
        QCOMPARE(client.vpnError(), "org.niti.error.AuthRequired");
        QCOMPARE(api->writes, 1);
        QVERIFY(!client.vpnBusy());
        QCOMPARE(adapterCalls, callsBeforeDenial);
        QSignalSpy saved(&client, &NitiClient::vpnSaveFinished);
        client.saveVpnProfile({{"name", "Home"}, {"eap_secret", ""}}, {});
        QCOMPARE(api->writes, 1);
        QVERIFY(!saved.first().first().toBool());
        client.saveVpnProfile({{"id", ""}, {"name", "Home"}, {"other", "ignored"}}, {});
        QCOMPARE(api->writes, 2);
        QVERIFY(saved.last().first().toBool());
        QCOMPARE(api->saved["profile_id"].toString(), "home");
        QVERIFY(!api->saved.contains("other"));
        api->delayProfiles = true;
        client.refreshVpn();
        const auto staleProfileRead = api->completeRead;
        api->hasProfile = api->delayProfiles = false;
        QVERIFY(staleProfileRead);
        Q_EMIT api->profilesChanged("office", true);
        staleProfileRead({QVariantMap{{"id", "office"}}}, {});
        QCOMPARE(replies["vpn_status"].size(), 1);
        replies["vpn_status"].takeFirst()(vpnSnapshot, {});
        QCOMPARE(client.vpnProfiles().size(), 1);
        QCOMPARE(client.vpnProfiles().first().toMap()["id"].toString(), "legacy");
        QVERIFY(client.vpnSas().isEmpty());
        client.saveVpnProfile({{"id", "office"}, {"name", "Office"}}, {});
        QVERIFY(!saved.last().first().toBool());
        QCOMPARE(client.vpnError(), "org.niti.error.NotFound");
        QCOMPARE(api->writes, 2);

        api->delayWrites = true;
        client.saveVpnProfile({{"id", ""}, {"name", "Branch"}}, {});
        QCOMPARE(api->writes, 3);
        QVERIFY(client.vpnBusy());
        const auto staleWrite = api->completeWrite;
        QVERIFY(staleWrite);
        client.loadVpnDiagnostics("legacy");
        api->delayProfiles = api->delayReads = true;
        client.refreshVpn();
        client.refreshCertificates();
        QCOMPARE(replies["vpn_status"].size(), 1);
        QCOMPARE(replies["vpn_diagnostics"].size(), 1);
        const auto staleLegacy = replies["vpn_status"].takeFirst();
        const auto staleDiagnostics = replies["vpn_diagnostics"].takeFirst();
        const auto pendingRead = api->completeRead;
        QVERIFY(pendingRead && api->completeLinks && api->completePersonal && api->completeCa);
        Q_EMIT api->profilesChanged();
        Q_EMIT api->ownerChanged(false);
        QVERIFY(!client.vpnBusy());
        QVERIFY(!saved.last().first().toBool());
        QCOMPARE(client.vpnError(), "org.niti.error.ServiceUnavailable");
        QVERIFY(client.vpnService().isEmpty());
        QVERIFY(client.vpnSas().isEmpty());
        QVERIFY(client.vpnProfiles().isEmpty());
        QVERIFY(client.caCerts().isEmpty());
        QVERIFY(!client.vpnDiagnosticsLoading());
        api->delayProfiles = api->delayReads = false;
        Q_EMIT api->ownerChanged(true);
        QCOMPARE(api->discoveries, 3);
        QCOMPARE(replies["vpn_status"].size(), 1);
        auto orphanSnapshot = vpnSnapshot;
        auto orphanProfiles = orphanSnapshot.value("profiles").toList();
        orphanProfiles.append(QVariantMap{{"id", "branch"}});
        orphanSnapshot["profiles"] = orphanProfiles;
        orphanSnapshot["sas"] = QVariantList{QVariantMap{{"id", "branch"}, {"state", "ESTABLISHED"}}};
        replies["vpn_status"].takeFirst()(orphanSnapshot, {});
        QCOMPARE(client.vpnProfiles().size(), 1);
        QCOMPARE(client.vpnProfiles().value(0).toMap().value("id").toString(), "legacy");
        QVERIFY(client.vpnSas().isEmpty());
        const auto requestsBeforeOrphanEdit = adapterCalls;
        const auto savesBeforeOrphanEdit = saved.count();
        client.saveVpnProfile({{"id", "branch"}, {"name", "Orphan"}}, {});
        QCOMPARE(saved.count(), savesBeforeOrphanEdit + 1);
        QVERIFY(!saved.last().first().toBool());
        QCOMPARE(client.vpnError(), "org.niti.error.NotFound");
        QCOMPARE(api->writes, 3);
        QCOMPARE(adapterCalls, requestsBeforeOrphanEdit);
        const auto savedBeforeStale = saved.count();
        client.saveVpnProfile({{"id", ""}, {"name", "Current"}}, {});
        staleWrite("old", {});
        pendingRead({QVariantMap{{"id", "stale"}}}, {});
        api->completeLinks({}, "org.niti.error.Failed");
        api->completePersonal({}, "org.niti.error.Failed");
        api->completeCa({}, "org.niti.error.Failed");
        staleLegacy({{"profiles", QVariantList{QVariantMap{{"id", "stale"}}}}}, {});
        staleDiagnostics({{"entries", QVariantList{"stale"}}}, {});
        QVERIFY(client.vpnDiagnostics().isEmpty());
        QVERIFY(client.vpnError().isEmpty());
        QCOMPARE(saved.count(), savedBeforeStale);
        QCOMPARE(client.pendingProfile(), "current");
        QCOMPARE(client.vpnProfiles().size(), 1);
        QCOMPARE(client.vpnProfiles().first().toMap()["id"].toString(), "legacy");
        QVERIFY(client.vpnSas().isEmpty());
        QVERIFY(client.vpnStatesKnown() && client.certificatesLoaded());
        QVERIFY(api->completeWrite);
        api->completeWrite("new", {});
        QVERIFY(saved.last().first().toBool());

        client.scanWifi();
        QCOMPARE(replies["wifi_scan"].size(), 1);
        QVERIFY(client.isScanning());
        client.refreshStatus();
        QCOMPARE(replies["network_status"].size(), 1);
        client.setRadio(false);
        QVERIFY(!client.isScanning());
        client.scanWifi();
        QCOMPARE(replies["wifi_scan"].size(), 1);
        replies["wifi_scan"].takeFirst()({{"networks", QVariantList{"stale"}}}, "stale_scan_error");
        QVERIFY(client.wifiNetworks().isEmpty());
        QVERIFY(!client.bannerIsError());
        QSignalSpy status(&client, &NitiClient::backendDataChanged);
        replies["network_status"].takeFirst()(networkSnapshot, "stale_status_error");
        QCOMPARE(status.count(), 0);
        QCOMPARE(replies["wifi_radio"].size(), 1);
        replies["wifi_radio"].takeFirst()({}, {});
        QCOMPARE(replies["network_status"].size(), 1);
        replies["network_status"].takeFirst()({{"wifi", QVariantMap{{"available", false}}}}, {});
        QCOMPARE(status.count(), 1);
        client.scanWifi();
        QVERIFY(replies["wifi_scan"].isEmpty());

        client.disconnectWifi("test-wlan");
        Q_EMIT api->networkTopologyChanged();
        QCOMPARE(replies["wifi_disconnect"].size(), 1);
        replies["wifi_disconnect"].takeFirst()({}, "stale_write_error");
        QVERIFY(client.bannerMessage().isEmpty());
        QVERIFY(!client.bannerIsError());
        status.clear();
        for (int i = 0; i < 5; ++i)
            Q_EMIT api->networkChanged();
        QTRY_COMPARE(replies["network_status"].size(), 1);
        replies["network_status"].takeFirst()(networkSnapshot, {});
        QCOMPARE(status.count(), 1);

        api->hasProfile = true;
        api->delayReads = true;
        Q_EMIT api->profilesChanged();
        QVERIFY(api->completeLinks);
        api->completeLinks({}, "org.niti.error.Failed");
        QVERIFY(client.vpnStatusLoaded());
        QVERIFY(!client.vpnStatesKnown());
        const auto tick = [&] {
            return QMetaObject::invokeMethod(&client.m_legacyRefresh, "timeout", Qt::DirectConnection);
        };
        const auto discoveryCount = api->discoveries;
        const auto profileReads = api->profiles;
        const auto linkReads = api->links;
        const auto credentialReads = api->credentials;
        QVERIFY(tick());
        QVERIFY(replies["vpn_status"].isEmpty());
        client.setMeterVisible(true);
        QVERIFY(tick());
        QCOMPARE(replies["vpn_status"].size(), 1);
        auto legacySnapshot = vpnSnapshot;
        legacySnapshot["sas"] = QVariantList{QVariantMap{{"id", "legacy"}, {"state", "ESTABLISHED"}}};
        replies["vpn_status"].takeFirst()(legacySnapshot, {});
        QCOMPARE(client.vpnProfiles().size(), 2);
        QVERIFY(!client.vpnProfiles().value(0).toMap().contains("legacy"));
        QCOMPARE(client.vpnProfiles().value(1).toMap().value("legacy"), QVariant(true));
        QCOMPARE(client.vpnSas().size(), 1);
        QCOMPARE(client.vpnSas().value(0).toMap().value("id").toString(), "legacy");
        QCOMPARE(client.vpnSas().value(0).toMap().value("state").toString(), "ESTABLISHED");
        const auto legacyActions = client.vpnActions().value("legacy").toStringList();
        QVERIFY(legacyActions.contains("disconnect") && !legacyActions.contains("connect"));

        const auto writes = api->writes;
        QVERIFY(tick());
        QCOMPARE(replies["vpn_status"].size(), 1);
        client.saveVpnProfile({{"id", ""}, {"name", "Unconfirmed"}}, {});
        QVERIFY(!saved.last().first().toBool());
        QCOMPARE(api->writes, writes);
        replies["vpn_status"].takeFirst()({}, "temporary_status_failure");
        client.saveVpnProfile({{"id", ""}, {"name", "Legacy"}}, {});
        QVERIFY(!saved.last().first().toBool());
        QCOMPARE(api->writes, writes);
        QVERIFY(replies["vpn_save"].isEmpty());

        api->delayWrites = false;
        client.saveVpnProfile({{"id", "office"}, {"legacy", true}}, {});
        QVERIFY(saved.last().first().toBool());
        QCOMPARE(api->writes, writes + 1);
        QVERIFY(replies["vpn_save"].isEmpty());
        QVERIFY(tick());
        QCOMPARE(replies["vpn_status"].size(), 1);
        replies["vpn_status"].takeFirst()(vpnSnapshot, {});
        QVERIFY(tick());
        QCOMPARE(replies["vpn_status"].size(), 1);
        const auto staleLegacyTick = replies["vpn_status"].takeFirst();
        client.connectVpn("legacy");
        QCOMPARE(replies["vpn_connect"].size(), 1);
        QVERIFY(client.vpnBusy());
        QCOMPARE(api->writes, writes + 1);
        replies["vpn_connect"].takeFirst()({}, {});
        QVERIFY(!client.vpnBusy());
        QCOMPARE(replies["vpn_status"].size(), 1);
        replies["vpn_status"].takeFirst()(legacySnapshot, {});
        auto staleSnapshot = legacySnapshot;
        staleSnapshot["sas"] = QVariantList{};
        staleLegacyTick(staleSnapshot, {});
        QCOMPARE(client.vpnSas().value(0).toMap().value("state").toString(), "ESTABLISHED");
        client.setMeterVisible(false);
        QVERIFY(tick());
        QVERIFY(replies["vpn_status"].isEmpty());
        QCOMPARE(api->discoveries, discoveryCount);
        QCOMPARE(api->profiles, profileReads);
        QCOMPARE(api->links, linkReads);
        QCOMPARE(api->credentials, credentialReads);
        api->delayProfiles = true;
        Q_EMIT api->profilesChanged();
        client.disconnectVpn("legacy");
        QVERIFY(replies["vpn_disconnect"].isEmpty());
        QCOMPARE(api->writes, writes + 1);
        QVERIFY(api->completeRead);
        api->completeRead({QVariantMap{{"id", "office"}}}, {});
        client.saveVpnProfile({{"id", "legacy"}, {"legacy", false}}, {});
        QCOMPARE(api->writes, writes + 1);
        QCOMPARE(replies["vpn_save"].size(), 1);
        replies["vpn_save"].takeFirst()({}, {});
        QVERIFY(saved.last().first().toBool());
    }

    void staleRecreatedProfileState()
    {
        auto *api = new Stub;
        NitiClient client(api, {});
        client.m_adapter = [&](const QStringList &args, NitiClient::Reply done, const QByteArray &) {
            if (args.first() == "network_status")
                done(networkSnapshot, {});
            else if (args.first() == "vpn_status")
                done(QVariantMap{}, {});
        };
        api->connected = true;
        client.start();
        QCOMPARE(client.vpnSas().value(0).toMap().value("state").toString(), "ESTABLISHED");

        api->delayWrites = api->delayReads = true;
        Q_EMIT api->linksChanged();
        const auto staleLinks = std::exchange(api->completeLinks, {});
        QVERIFY(staleLinks);
        client.deleteVpnProfile("office");
        QVERIFY(api->completeWrite);
        api->hasProfile = false;
        api->completeWrite("deleted", {});
        QVERIFY(!client.vpnBusy());
        QVERIFY(client.vpnSas().isEmpty());

        api->hasProfile = true;
        Q_EMIT api->profilesChanged("office", false);
        QCOMPARE(client.vpnProfiles().value(0).toMap().value("id").toString(), "office");
        QVERIFY(api->completeLinks);
        QVERIFY(client.vpnSas().isEmpty());
        staleLinks({QVariantMap{{"type", "vpn-profile"}, {"profile_id", "office"},
                                {"state", "Connected"}}}, {});
        QVERIFY(client.vpnSas().isEmpty());

        api->completeLinks({QVariantMap{{"type", "vpn-profile"}, {"profile_id", "office"},
                                      {"state", "Disconnected"}}}, {});
        QCOMPARE(client.vpnSas().value(0).toMap().value("state").toString(), "Disconnected");
    }

    void absentServiceRecovery()
    {
        const auto address = privateBusAddress();
        QVERIFY(!address.isEmpty());
        auto bus = QDBusConnection::connectToBus(QString::fromUtf8(address), "absent-client");
        auto server = QDBusConnection::connectToBus(QString::fromUtf8(address), "late-double");
        QVERIFY(bus.isConnected() && server.isConnected());
        Daemon daemon;
        QVERIFY(server.registerVirtualObject(path, &daemon));
        NitiClient client(new NitiDbus(bus), {});
        QStringList adapterCalls;
        client.m_adapter = [&](const QStringList &args, NitiClient::Reply done, const QByteArray &) {
            adapterCalls.append(args.first());
            if (args.first() == "network_status")
                done(networkSnapshot, {});
            else if (args.first() == "vpn_status")
                done(vpnSnapshot, {});
            else
                QFAIL("Unexpected transitional adapter request");
        };
        client.start();
        QTRY_VERIFY(!client.vpnError().isEmpty());
        QCOMPARE(client.vpnError(), "org.niti.error.NotInstalled");
        QVERIFY(!client.vpnStatusLoaded() && client.vpnProfiles().isEmpty());
        client.deleteVpnProfile("office");
        QCOMPARE(adapterCalls, QStringList{"network_status"});

        QVERIFY(server.registerService(service));
        QTRY_VERIFY(client.vpnStatusLoaded() && client.vpnStatesKnown() && client.certificatesLoaded());
        QVERIFY(client.vpnError().isEmpty());
        QCOMPARE(client.vpnProfiles().value(0).toMap().value("id").toString(), "office");
        QCOMPARE(daemon.versions, 1);
        QCOMPARE(daemon.capabilities, 1);
        QCOMPARE(daemon.writes, 0);
    }

    void staleDiagnostics()
    {
        auto *api = new Stub;
        NitiClient client(api, {});
        client.m_adapter = [](const QStringList &args, NitiClient::Reply done, const QByteArray &) {
            if (args.first() == "network_status")
                done(networkSnapshot, {});
            else if (args.first() == "vpn_status")
                done(vpnSnapshot, {});
            else
                QFAIL("Unexpected transitional adapter request");
        };
        client.start();
        api->delayWrites = true;
        client.connectVpn("office");
        QVERIFY(api->completeWrite);
        client.loadVpnDiagnostics("office");
        QCOMPARE(client.vpnDiagnosticsStatus(), "noOperation");
        QSignalSpy changes(&client, &NitiClient::diagnosticsChanged);
        std::exchange(api->completeWrite, {})("1", {});
        QVERIFY(client.vpnDiagnosticsStatus().isEmpty());
        QCOMPARE(changes.count(), 1);
        QVERIFY(!api->completeDiagnostics);
        client.loadVpnDiagnostics("office");
        QCOMPARE(api->requestedOperation, "1");
        auto first = std::exchange(api->completeDiagnostics, {});
        QVERIFY(first);
        api->connected = true;
        Q_EMIT api->linksChanged();
        client.disconnectVpn("office");
        QVERIFY(api->completeWrite);
        client.loadVpnDiagnostics("unknown");
        std::exchange(api->completeWrite, {})("2", {});
        QCOMPARE(client.diagnosticsProfile(), "unknown");
        QCOMPARE(client.vpnDiagnosticsStatus(), "absent");
        client.loadVpnDiagnostics("office");
        QCOMPARE(api->requestedOperation, "2");
        first({}, "org.niti.error.AuthRequired");
        QVERIFY(client.vpnDiagnosticsLoading());
        QVERIFY(api->completeDiagnostics);
        client.loadVpnDiagnostics("unknown");
        api->completeDiagnostics({QVariantMap{{"message", "Connected"}}}, {});
        QVERIFY(client.vpnDiagnostics().isEmpty());
        QCOMPARE(client.diagnosticsProfile(), "unknown");
        QCOMPARE(client.vpnDiagnosticsStatus(), "absent");

        client.loadVpnDiagnostics("office");
        auto old = std::exchange(api->completeDiagnostics, {});
        QVERIFY(old);
        api->hasProfile = false;
        Q_EMIT api->profilesChanged();
        api->hasProfile = true;
        Q_EMIT api->profilesChanged();
        old({QVariantMap{{"message", "Connected"}}}, {});
        QVERIFY(client.vpnDiagnostics().isEmpty());
        client.loadVpnDiagnostics("office");
        QCOMPARE(client.vpnDiagnosticsStatus(), "noOperation");
        QVERIFY(!api->completeDiagnostics);
    }

    void vpnDiagnostics()
    {
        const auto address = privateBusAddress();
        QVERIFY(!address.isEmpty());
        auto bus = QDBusConnection::connectToBus(QString::fromUtf8(address), "diagnostics-client");
        auto server = QDBusConnection::connectToBus(QString::fromUtf8(address), "diagnostics-daemon");
        Daemon daemon;
        QVERIFY(server.registerVirtualObject(path, &daemon));
        QVERIFY(server.registerService(service));
        NitiClient client(new NitiDbus(bus), {});
        client.m_adapter = [](const QStringList &args, NitiClient::Reply done, const QByteArray &) {
            if (args.first() == "network_status")
                done(networkSnapshot, {});
            else if (args.first() == "vpn_status")
                done(vpnSnapshot, {});
            else
                QFAIL("Managed diagnostics reached the transitional adapter");
        };
        client.start();
        QTRY_VERIFY(client.vpnStatusLoaded());
        auto signal = QDBusMessage::createSignal(path, service + ".Connection", "ConnectionStateChanged");
        signal << QVariantMap{{"profile_id", "office"}, {"state", "Connected"}, {"operation_id", "other"}};
        daemon.connected = true;
        QVERIFY(server.send(signal));
        QTRY_COMPARE(client.vpnSas().value(0).toMap()["state"].toString(), "ESTABLISHED");
        const auto status = [&] { return client.vpnDiagnosticsStatus(); };
        client.loadVpnDiagnostics("office");
        QCOMPARE(status(), "noOperation");
        QCOMPARE(daemon.diagnostics, 0);

        daemon.connected = false;
        auto disconnected = QDBusMessage::createSignal(path, service + ".Connection", "ConnectionStateChanged");
        disconnected << QVariantMap{{"profile_id", "office"}, {"state", "Disconnected"}};
        QVERIFY(server.send(disconnected));
        QTRY_COMPARE(client.vpnSas().value(0).toMap()["state"].toString(), "Disconnected");
        client.connectVpn("office");
        QTRY_VERIFY(!client.vpnBusy());
        const QVariantMap entry{{"ts", 1000000ULL}, {"level", "info"}, {"message", "Connected"}};
        daemon.entries = {entry};
        client.loadVpnDiagnostics("office");
        QTRY_COMPARE(status(), "ready");
        QCOMPARE(client.vpnDiagnostics(), QVariantList{entry});
        QCOMPARE(daemon.diagnostics, 1);

        daemon.entries.clear();
        client.loadVpnDiagnostics("office");
        QTRY_COMPARE(status(), "empty");
        QVERIFY(client.vpnDiagnostics().isEmpty());
        for (const auto &[error, expected] : QList<QPair<QString, QString>>{
                 {"AuthRequired", "denied"}, {"NotFound", "absent"}, {"ServiceUnavailable", "unavailable"}}) {
            daemon.diagnosticsError = "org.niti.error." + error;
            client.loadVpnDiagnostics("office");
            QTRY_COMPARE(status(), expected);
            QVERIFY(client.vpnDiagnostics().isEmpty());
        }
        daemon.diagnosticsError.clear();
        daemon.entries = {entry, QVariantMap{{"ts", 2000000ULL}, {"level", "info"}, {"message", "provider detail"}}};
        client.loadVpnDiagnostics("office");
        QTRY_VERIFY(!client.vpnDiagnosticsLoading());
        QCOMPARE(status(), "unavailable");
        QVERIFY(client.vpnDiagnostics().isEmpty());
        QCOMPARE(daemon.diagnostics, 6);

        daemon.connected = true;
        QVERIFY(server.send(signal));
        QTRY_COMPARE(client.vpnSas().value(0).toMap()["state"].toString(), "ESTABLISHED");
        daemon.mismatch = true;
        client.disconnectVpn("office");
        QTRY_VERIFY(!client.vpnBusy());
        client.loadVpnDiagnostics("office");
        QCOMPARE(status(), "noOperation");
        daemon.mismatch = false;
        client.disconnectVpn("office");
        QTRY_VERIFY(!client.vpnBusy());
        daemon.entries.clear();
        client.loadVpnDiagnostics("office");
        QTRY_COMPARE(status(), "empty");
        QCOMPARE(daemon.diagnostics, 7);
        QVERIFY(server.unregisterService(service));
        QTRY_VERIFY(!client.vpnStatusLoaded());
        QVERIFY(server.registerService(service));
        QTRY_VERIFY(client.vpnStatusLoaded());
        client.loadVpnDiagnostics("office");
        QCOMPARE(status(), "noOperation");
    }

    void capabilitiesChanged()
    {
        const auto address = privateBusAddress();
        QVERIFY(!address.isEmpty());
        auto bus = QDBusConnection::connectToBus(QString::fromUtf8(address), "capabilities-client");
        auto server = QDBusConnection::connectToBus(QString::fromUtf8(address), "capabilities-server");
        Daemon daemon;
        QVERIFY(server.registerVirtualObject(path, &daemon));
        QVERIFY(server.registerService(service));
        NitiClient client(new NitiDbus(bus), {});
        int legacyWrites = 0;
        client.m_adapter = [&](const QStringList &args, NitiClient::Reply done, const QByteArray &) {
            if (args.first() == "network_status")
                done(networkSnapshot, {});
            else if (args.first() == "vpn_status")
                done(vpnSnapshot, {});
            else if (args == QStringList{"vpn_connect", "legacy"}) {
                ++legacyWrites;
                done({}, {});
            } else
                QFAIL("Unexpected transitional adapter request");
        };
        const auto actions = [&](const QString &id = "office") {
            return client.property("vpnActions").toMap().value(id).toStringList();
        };
        const auto changed = [&] {
            auto msg = QDBusMessage::createSignal(path, service + ".Connection", "CapabilitiesChanged");
            msg << QVariantMap{{"implemented", declared}};
            return server.send(msg);
        };
        client.start();
        QTRY_VERIFY(client.vpnStatusLoaded() && client.vpnStatesKnown());
        daemon.holdCapabilities = true;
        daemon.connected = true;
        QVERIFY(changed());
        QTRY_COMPARE(client.vpnSas().value(0).toMap()["state"].toString(), "ESTABLISHED");
        QCOMPARE(daemon.capabilities, 2);
        QCOMPARE(daemon.delayed.size(), 1);
        QVERIFY(actions().isEmpty());
        client.disconnectVpn("office");
        QVERIFY(!client.vpnBusy());

        daemon.holdCapabilities = false;
        daemon.implemented["profiles"] = QStringList{"list", "connect"};
        QVERIFY(changed());
        QTRY_VERIFY(actions("legacy").contains("connect"));
        QVERIFY(actions().isEmpty());
        QVERIFY(server.send(daemon.delayed.takeFirst()));
        daemon.connected = false;
        QVERIFY(server.send(QDBusMessage::createSignal(path, service + ".Connection", "ConnectionStateChanged")));
        QTRY_COMPARE(actions(), QStringList{"connect"});
        QVERIFY(actions("").isEmpty());
        client.disconnectVpn("office");
        client.deleteVpnProfile("office");
        client.saveVpnProfile({{"id", "office"}, {"legacy", true}}, {});
        client.saveVpnProfile({{"name", "Home"}}, {});
        QVERIFY(!client.vpnBusy());
        QCOMPARE(daemon.writes, 0);
        client.connectVpn("legacy");
        QCOMPARE(legacyWrites, 1);
        client.connectVpn("office");
        QTRY_COMPARE(daemon.writes, 1);
        QTRY_VERIFY(!client.vpnBusy());

        daemon.implemented["profiles"] = "connect";
        QVERIFY(changed());
        QTRY_VERIFY(!client.vpnError().isEmpty());
        QVERIFY(actions().isEmpty());
        client.connectVpn("office");
        QVERIFY(!client.vpnBusy());
        daemon.implemented["profiles"] = QStringList{"connect", "save"};
        QVERIFY(changed());
        QTRY_COMPARE(client.vpnError(), "org.niti.error.NotInstalled");
        QVERIFY(actions().isEmpty() && actions("").isEmpty());
        daemon.implemented = declared;
        daemon.holdCapabilities = true;
        QVERIFY(changed());
        QTRY_COMPARE(daemon.delayed.size(), 1);
        QVERIFY(server.unregisterService(service));
        QTRY_VERIFY(!client.vpnStatusLoaded());
        QVERIFY(server.registerService(service));
        QTRY_COMPARE(daemon.delayed.size(), 2);
        daemon.implemented["profiles"] = QStringList{"list", "delete"};
        daemon.holdCapabilities = false;
        QVERIFY(changed());
        QTRY_COMPARE(actions(), QStringList{"delete"});
        QVERIFY(server.send(daemon.delayed.takeFirst()));
        QVERIFY(server.send(daemon.delayed.takeFirst()));
        daemon.connected = true;
        QVERIFY(server.send(QDBusMessage::createSignal(path, service + ".Connection", "ConnectionStateChanged")));
        QTRY_COMPARE(client.vpnSas().value(0).toMap()["state"].toString(), "ESTABLISHED");
        QCOMPARE(actions(), QStringList{"delete"});
        QCOMPARE(daemon.writes, 1);
        QVERIFY(server.unregisterService(service));
        QTRY_VERIFY(!client.vpnStatusLoaded());
        daemon.implemented["profiles"] = QStringList{};
        const auto beforeEmpty = daemon.capabilities;
        QVERIFY(server.registerService(service));
        QTRY_VERIFY(client.vpnStatesKnown() && client.certificatesLoaded());
        QCOMPARE(daemon.capabilities, beforeEmpty + 1);
        QVERIFY(actions().isEmpty() && actions("").isEmpty());
        daemon.implemented["profiles"] = QStringList{"list", "save"};
        QVERIFY(changed());
        QTRY_VERIFY(client.vpnStatusLoaded());
        QCOMPARE(actions(""), QStringList{"save"});
        QCOMPARE(client.vpnProfiles().size(), 2);
        QVERIFY(actions("legacy").contains("connect"));
        client.saveVpnProfile({{"name", "Branch"}}, {});
        QTRY_COMPARE(daemon.writes, 2);
        QTRY_VERIFY(!client.vpnBusy());
        QCOMPARE(daemon.lastWrite["profile_id"].toString(), "branch");
        client.connectVpn("legacy");
        QCOMPARE(legacyWrites, 2);
    }

    void vpnObservation()
    {
        const auto address = privateBusAddress();
        QVERIFY(!address.isEmpty());
        auto bus = QDBusConnection::connectToBus(QString::fromUtf8(address), "observation-client");
        auto server = QDBusConnection::connectToBus(QString::fromUtf8(address), "observation-server");
        Daemon daemon;
        daemon.implemented["vpn_observation"] = true;
        QVERIFY(server.registerVirtualObject(path, &daemon));
        QVERIFY(server.registerService(service));
        NitiClient client(new NitiDbus(bus), {});
        int adapterCalls = 0;
        client.m_adapter = [&](const QStringList &args, NitiClient::Reply done, const QByteArray &) {
            ++adapterCalls;
            if (args.first() == "network_status")
                done(networkSnapshot, {});
            else if (args.first() == "vpn_status")
                done(vpnSnapshot, {});
            else
                QFAIL("Unexpected transitional adapter request");
        };
        const auto supported = [&] { return client.property("vpnObservationSupported").toBool(); };
        const auto enabled = [&] { return client.property("canObserveVpn").toBool(); };
        const auto status = [&] { return client.property("vpnObservationStatus").toString(); };
        const auto reference = [&](const QString &value) {
            QVERIFY(client.setProperty("vpnObservationReference", value));
        };
        const auto observe = [&] { QVERIFY(QMetaObject::invokeMethod(&client, "observeVpn")); };
        const auto advertise = [&](const QVariant &value) {
            daemon.observationCapability = value;
            auto signal = QDBusMessage::createSignal(path, service + ".Connection", "CapabilitiesChanged");
            signal << QVariantMap{{"vpn_observation", true}};
            QVERIFY(server.send(signal));
        };
        const auto actions = [&] { return client.vpnActions().value("office").toStringList(); };
        client.start();
        QTRY_VERIFY(actions().contains("connect"));
        const auto profileActions = client.vpnActions();
        const auto sas = client.vpnSas();
        const int initialCalls = adapterCalls;
        const QString adminId = "A.b-_" + QString(59, '7');
        QVERIFY(client.property("vpnObservationSupported").isValid());
        QVERIFY(!supported() && !enabled());
        reference(adminId);
        observe();
        for (const auto &value : QVariantList{false, 1, QStringLiteral("true")}) {
            const int profiles = daemon.profiles;
            advertise(value);
            QTRY_COMPARE(daemon.profiles, profiles + 1);
            QTRY_COMPARE(client.vpnActions(), profileActions);
            QVERIFY(!supported() && !enabled());
            observe();
        }
        advertise(true);
        QTRY_VERIFY(supported());
        QTRY_COMPARE(client.vpnActions(), profileActions);
        QVERIFY(status().isEmpty() && daemon.observations.isEmpty());
        for (const auto &bad : QStringList{"", ".office", "-name", " id", "a/b", "a\n", "é", adminId + "1"}) {
            reference(bad);
            QVERIFY(!enabled());
            observe();
        }
        reference(adminId);
        QVERIFY(enabled());
        daemon.holdObservation = true;
        observe();
        QCOMPARE(status(), "loading");
        QVERIFY(!enabled() && !client.vpnBusy());
        observe();
        QTRY_COMPARE(daemon.delayed.size(), 1);
        QCOMPARE(daemon.observations, QStringList{adminId});
        QVERIFY(server.send(daemon.delayed.takeFirst()));
        QTRY_COMPARE(status(), "Installed");
        reference("B");
        QVERIFY(status().isEmpty());

        daemon.holdObservation = false;
        const auto check = [&](const QVariant &result, const QString &error, const QString &expected) {
            const auto count = daemon.observations.size();
            daemon.observationResult = result;
            daemon.observationError = error;
            observe();
            QTRY_COMPARE(status(), expected);
            QCOMPARE(daemon.observations.size(), count + 1);
            QCOMPARE(daemon.observations.last(), "B");
            QCOMPARE(client.vpnActions(), profileActions);
            QCOMPARE(client.vpnSas(), sas);
            QVERIFY(client.vpnError().isEmpty());
        };
        check("Absent", {}, "Absent");
        check({}, "org.niti.error.AuthRequired", "denied");
        check({}, "org.freedesktop.DBus.Error.AccessDenied", "denied");
        check({}, "org.niti.error.ServiceUnavailable", "unavailable");
        check({}, "org.niti.error.InvalidArg", "invalidReference");
        check({}, "org.niti.error.Failed", "ambiguous");
        check("Connected", {}, "invalidResponse");
        check(1u, {}, "invalidResponse");
        check({}, "org.freedesktop.DBus.Error.UnknownMethod", "unsupported");
        QVERIFY(!supported() && !enabled());
        const auto before = daemon.observations.size();
        observe();
        advertise(true);
        QTRY_VERIFY(supported());
        QCOMPARE(daemon.observations.size(), before);
        QVERIFY(status().isEmpty());
        QCOMPARE(adapterCalls, initialCalls);
        QCOMPARE(daemon.writes, 0);

        daemon.observationError.clear();
        daemon.holdObservation = true;
        daemon.observationResult = "Installed";
        reference("A");
        observe();
        QTRY_COMPARE(daemon.delayed.size(), 1);
        reference("B");
        reference("A");
        QVERIFY(status().isEmpty() && enabled());
        daemon.observationResult = "Absent";
        observe();
        QTRY_COMPARE(daemon.delayed.size(), 2);
        QVERIFY(server.send(daemon.delayed.takeLast()));
        QTRY_COMPARE(status(), "Absent");
        const auto deliverStale = [&] {
            QVERIFY(server.send(daemon.delayed.takeFirst()));
            daemon.connected = !daemon.connected;
            QVERIFY(server.send(QDBusMessage::createSignal(path, service + ".Connection", "ConnectionStateChanged")));
            QTRY_COMPARE(client.vpnSas().value(0).toMap()["state"].toString(),
                         daemon.connected ? "ESTABLISHED" : "Disconnected");
        };
        deliverStale();
        QCOMPARE(status(), "Absent");
        observe();
        QTRY_COMPARE(daemon.delayed.size(), 1);
        advertise(false);
        QTRY_VERIFY(!supported());
        QVERIFY(status().isEmpty());
        advertise(true);
        QTRY_VERIFY(supported());
        deliverStale();
        QVERIFY(status().isEmpty());
        reference("A");
        observe();
        QTRY_COMPARE(daemon.delayed.size(), 1);
        QVERIFY(server.unregisterService(service));
        QTRY_VERIFY(!supported());
        QVERIFY(status().isEmpty());
        QVERIFY(server.registerService(service));
        QTRY_VERIFY(supported());
        QTRY_VERIFY(client.vpnStatesKnown() && client.vpnStatusLoaded());
        QVERIFY(client.vpnObservationReference().isEmpty());
        reference("A");
        deliverStale();
        QVERIFY(status().isEmpty());
        daemon.implemented["profiles"] = QStringList{};
        QVERIFY(server.unregisterService(service));
        QTRY_VERIFY(!supported());
        QVERIFY(server.registerService(service));
        QTRY_VERIFY(supported() && client.vpnStatesKnown());
        QVERIFY(!client.vpnStatusLoaded());
        reference("A");
        daemon.holdObservation = false;
        observe();
        QTRY_COMPARE(status(), "Absent");
        QCOMPARE(daemon.observations.size(), before + 5);
        QCOMPARE(daemon.writes, 0);
    }

    void subscriptions()
    {
        const auto address = privateBusAddress();
        QVERIFY(!address.isEmpty());
        auto bus = QDBusConnection::connectToBus(QString::fromUtf8(address), "m2-client");
        auto server = QDBusConnection::connectToBus(QString::fromUtf8(address), "double");
        QVERIFY(bus.isConnected() && server.isConnected());
        Daemon daemon;
        QVERIFY(server.registerVirtualObject(path, &daemon));
        QVERIFY(server.registerService(service));
        auto *api = new NitiDbus(bus);
        NitiClient::Reply scanReply;
        NitiClient client(api, {});
        client.m_adapter = [&](const QStringList &args, NitiClient::Reply done, const QByteArray &) {
            if (args.first() == "network_status")
                done(networkSnapshot, {});
            else if (args.first() == "vpn_status")
                done(vpnSnapshot, {});
            else if (args.first() == "wifi_scan")
                scanReply = std::move(done);
            else
                QFAIL("Unexpected transitional adapter request");
        };
        client.start();
        const auto ready = [&] { return client.vpnStatesKnown() && client.vpnStatusLoaded(); };
        const auto startup = [&] {
            return QStringLiteral("error=%1; GetVersion=%2 GetCapabilities=%3 ListProfiles=%4 ListLinks=%5; "
                                  "profilesLoaded=%6 statesKnown=%7")
                .arg(client.vpnError()).arg(daemon.versions).arg(daemon.capabilities).arg(daemon.profiles)
                .arg(daemon.links).arg(client.vpnStatusLoaded()).arg(client.vpnStatesKnown());
        };
        QTRY_VERIFY2(ready() || !client.vpnError().isEmpty(), qPrintable(startup()));
        QVERIFY2(ready(), qPrintable(startup()));
        QTRY_VERIFY(client.certificatesLoaded());
        QCOMPARE(daemon.versions, 1);
        QCOMPARE(daemon.capabilities, 1);
        QTRY_COMPARE(client.vpnProfiles().size(), 2);
        QCOMPARE(client.vpnProfiles().first().toMap()["id"].toString(), "office");
        QCOMPARE(client.vpnSas().first().toMap()["state"].toString(), "Disconnected");
        QTRY_VERIFY(client.backendData().contains("links"));
        const auto notify = [server](const QString &event, const QVariantMap &payload) {
            auto msg = QDBusMessage::createSignal(path, service + ".Connection", event);
            msg << payload;
            return server.send(msg);
        };
        daemon.connected = true;
        QVERIFY(notify("ConnectionStateChanged", {{"profile_id", "office"}, {"state", "Connected"}}));
        QTRY_COMPARE(client.vpnSas().value(0).toMap()["state"].toString(), "ESTABLISHED");
        QCOMPARE(daemon.links, 2);
        QCOMPARE(daemon.profiles, 1);
        QVERIFY(notify("ConnectionStateChanged", {{"profile_id", "office"}, {"state", "Disconnected"},
            {"reason", "failed"}, {"error", "org.niti.error.Failed"}}));
        QTRY_COMPARE(client.vpnError(), "org.niti.error.Failed");
        client.clearVpnError();
        QVERIFY(notify("ConnectionStateChanged", {{"profile_id", "office"}, {"state", "Disconnected"},
            {"reason", "failed"}, {"error", "not a public error"}}));
        QTRY_COMPARE(client.vpnError(), "org.niti.error.Failed");
        QTRY_COMPARE(daemon.links, 4);
        QCOMPARE(client.vpnSas().value(0).toMap()["state"].toString(), "ESTABLISHED");
        QCOMPARE(client.caCerts().first().toMap()["id"].toString(), "id-ca");
        QCOMPARE(client.personalCerts().first().toMap()["id"].toString(), "id-personal");
        daemon.credentialPrefix = "updated-";
        QVERIFY(notify("CredentialChanged", {{"credential_id", "updated-ca"}, {"change", "imported"}}));
        QTRY_COMPARE(client.caCerts().value(0).toMap()["id"].toString(), "updated-ca");
        QCOMPARE(client.personalCerts().value(0).toMap()["id"].toString(), "updated-personal");
        daemon.deny = true;
        client.deleteVpnProfile("office");
        QTRY_COMPARE(client.vpnError(), "org.niti.error.AuthRequired");
        QCOMPARE(daemon.writes, 1);
        QVERIFY(!client.vpnBusy());

        daemon.deny = false;
        QSignalSpy saved(&client, &NitiClient::vpnSaveFinished);
        client.saveVpnProfile({{"name", "Home"}, {"eap_secret", ""}}, {});
        QCOMPARE(saved.count(), 1);
        QVERIFY(!saved.first().first().toBool());
        QCOMPARE(daemon.writes, 1);
        client.saveVpnProfile({{"name", "Home"}, {"remote_ts", QVariantList{"192.0.2.0/24"}},
                               {"unrecognized", "ignored"}}, {});
        QTRY_COMPARE(saved.count(), 2);
        QVERIFY(saved.last().first().toBool());
        QCOMPARE(daemon.lastWrite["profile_id"].toString(), "home");
        QVERIFY(!daemon.lastWrite.contains("unrecognized"));
        QCOMPARE(daemon.lastWrite["remote_ts"].toStringList(), QStringList{"192.0.2.0/24"});
        daemon.profileId.clear();
        QVERIFY(notify("ProfileChanged", {{"profile_id", "office"}, {"change", "deleted"}}));
        QTRY_COMPARE(daemon.profiles, 2);
        QTRY_COMPARE(daemon.links, 5);
        client.refreshVpn();
        QTRY_COMPARE(client.vpnProfiles().size(), 1);
        QCOMPARE(client.vpnProfiles().first().toMap()["id"].toString(), "legacy");
        QVERIFY(client.vpnSas().isEmpty());
        QVERIFY(server.unregisterService(service));
        QTRY_VERIFY(!client.vpnStatusLoaded());
        QVERIFY(client.vpnSas().isEmpty());
        QVERIFY(client.vpnProfiles().isEmpty());
        QVERIFY(client.personalCerts().isEmpty());
        daemon.profileId = "new";
        QVERIFY(server.registerService(service));
        QTRY_VERIFY(client.vpnStatusLoaded());
        QTRY_VERIFY(client.vpnStatesKnown() && client.certificatesLoaded());
        QCOMPARE(daemon.versions, 2);
        QCOMPARE(daemon.capabilities, 2);
        QCOMPARE(client.vpnProfiles().size(), 2);
        QCOMPARE(client.vpnProfiles().first().toMap()["id"].toString(), "new");

        auto replacementServer = QDBusConnection::connectToBus(QString::fromUtf8(address), "replacement-double");
        QVERIFY(replacementServer.isConnected() && replacementServer.baseService() != server.baseService());
        Daemon replacement;
        replacement.profileId = "replacement";
        QVERIFY(replacementServer.registerVirtualObject(path, &replacement));
        const auto oldWrites = daemon.writes;
        QVERIFY(server.unregisterService(service));
        QVERIFY(replacementServer.registerService(service));
        QVERIFY(client.vpnStatusLoaded());
        client.saveVpnProfile({{"id", "new"}, {"name", "Before owner notification"}}, {});
        QTRY_COMPARE(daemon.writes, oldWrites + 1);
        QCOMPARE(replacement.writes, 0);
        QTRY_COMPARE(client.vpnProfiles().value(0).toMap()["id"].toString(), "replacement");
        client.saveVpnProfile({{"id", "replacement"}, {"name", "After owner notification"}}, {});
        QTRY_COMPARE(replacement.writes, 1);

        auto iwdServer = QDBusConnection::connectToBus(QString::fromUtf8(address), "iwd-double");
        QVERIFY(iwdServer.isConnected());
        QSignalSpy refreshed(&client, &NitiClient::backendDataChanged);
        QVERIFY(iwdServer.registerService("net.connman.iwd"));
        QTRY_VERIFY(refreshed.count() > 0);
        refreshed.clear();
        for (int i = 0; i < 3; i++) {
            auto msg = QDBusMessage::createSignal("/sta", "org.freedesktop.DBus.Properties", "PropertiesChanged");
            msg << "net.connman.iwd.Station" << QVariantMap{{"State", "disconnected"}} << QStringList{};
            QVERIFY(iwdServer.send(msg));
        }
        QTRY_COMPARE(refreshed.count(), 1);
        refreshed.clear();
        QVERIFY(server.registerService("org.freedesktop.NetworkManager"));
        QTRY_COMPARE(refreshed.count(), 1);
        for (const auto &member : {"DeviceAdded", "DeviceRemoved"}) {
            refreshed.clear();
            auto msg = QDBusMessage::createSignal("/org/freedesktop/NetworkManager",
                                                  "org.freedesktop.NetworkManager", member);
            msg << QVariant::fromValue(QDBusObjectPath("/org/freedesktop/NetworkManager/Devices/1"));
            QVERIFY(server.send(msg));
            QTRY_COMPARE(refreshed.count(), 1);
        }

        using IwdInterfaces = QMap<QString, QVariantMap>;
        qDBusRegisterMetaType<IwdInterfaces>();
        const auto iwdObjectsChanged = [iwdServer](const QString &event, const QString &object, const QVariant &data) {
            auto msg = QDBusMessage::createSignal("/", "org.freedesktop.DBus.ObjectManager", event);
            msg << QVariant::fromValue(QDBusObjectPath(object)) << data;
            return iwdServer.send(msg);
        };
        QSignalSpy networkEvents(api, &NitiApi::networkChanged);
        client.scanWifi();
        QVERIFY(client.isScanning() && scanReply);
        QVERIFY(iwdObjectsChanged("InterfacesAdded", "/sta/network",
            QVariant::fromValue(IwdInterfaces{{"net.connman.iwd.Network", {}}})));
        QTRY_COMPARE(networkEvents.count(), 1);
        QVERIFY(client.isScanning());
        QVERIFY(iwdObjectsChanged("InterfacesRemoved", "/sta", QStringList{"net.connman.iwd.Device"}));
        QTRY_VERIFY(!client.isScanning());
        std::exchange(scanReply, {})({{"networks", QVariantList{"removed"}}}, {});
        QVERIFY(client.wifiNetworks().isEmpty());

        client.refreshStatus();
        client.scanWifi();
        QVERIFY(client.isScanning() && scanReply);
        QVERIFY(iwdObjectsChanged("InterfacesAdded", "/sta",
            QVariant::fromValue(IwdInterfaces{{"net.connman.iwd.Station", {}}})));
        QTRY_VERIFY(!client.isScanning());
        std::exchange(scanReply, {})({{"networks", QVariantList{"replaced"}}}, {});
        QVERIFY(client.wifiNetworks().isEmpty());
    }
};

QTEST_GUILESS_MAIN(ClientTest)
#include "m2_client.moc"
