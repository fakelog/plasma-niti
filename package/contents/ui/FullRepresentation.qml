import QtQuick
import QtQuick.Layouts
import QtQuick.Controls as QQC2
import org.kde.kirigami as Kirigami
import org.kde.plasma.plasmoid
import org.kde.plasma.components as PlasmaComponents3
import org.kde.plasma.extras as PlasmaExtras

Item {
    id: root

    property PlasmoidItem plasmoidItem: null

    Layout.preferredWidth: Kirigami.Units.gridUnit * 22
    Layout.preferredHeight: Kirigami.Units.gridUnit * 26
    Layout.minimumWidth: Kirigami.Units.gridUnit * 18
    Layout.minimumHeight: Kirigami.Units.gridUnit * 16

    implicitWidth: Layout.preferredWidth
    implicitHeight: Layout.preferredHeight

    readonly property var backendData: (plasmoidItem && plasmoidItem.backendData) ? plasmoidItem.backendData : ({})
    readonly property var wifi: backendData.wifi || ({ available: false })

    readonly property var vpnProfiles: (plasmoidItem && plasmoidItem.vpnProfiles) ? plasmoidItem.vpnProfiles : []
    readonly property var vpnSas: (plasmoidItem && plasmoidItem.vpnSas) ? plasmoidItem.vpnSas : []
    readonly property var vpnService: (plasmoidItem && plasmoidItem.vpnService) ? plasmoidItem.vpnService : ({})
    readonly property bool vpnInstalled: Boolean(plasmoidItem && plasmoidItem.vpnInstalled)
    readonly property string vpnServiceError: (plasmoidItem && plasmoidItem.vpnServiceError) || ""
    readonly property string vpnStatusError: (plasmoidItem && plasmoidItem.vpnStatusError) || ""

    function vpnSaLines(profileId) {
        const result = [];
        for (let i = 0; i < vpnSas.length; i++) {
            const sa = vpnSas[i];
            if (sa && sa.state === "ESTABLISHED" && (sa.id === profileId || sa.ike === "niti-" + profileId)) {
                result.push(sa);
            }
        }
        return result;
    }

    function vpnAnySa(profileId) {
        for (let i = 0; i < vpnSas.length; i++) {
            const sa = vpnSas[i];
            if (sa && (sa.id === profileId || sa.ike === "niti-" + profileId)) {
                return sa;
            }
        }
        return null;
    }

    function splitList(text) {
        const parts = String(text || "").split(/[\s,;]+/);
        const out = [];
        for (let i = 0; i < parts.length; i++) {
            const value = parts[i].trim();
            if (value.length > 0) {
                out.push(value);
            }
        }
        return out;
    }

    property var expandedItems: ({})
    function isItemExpanded(key) {
        return Boolean(expandedItems[key]);
    }
    function setItemExpanded(key, val) {
        expandedItems[key] = val;
    }
    function hasAnyExpandedItem() {
        for (let k in expandedItems) {
            if (expandedItems[k]) return true;
        }
        return false;
    }

    ListModel {
        id: connectionsModel
    }

    function updateConnectionsModel() {
        const search = toolbar.searchText.toLowerCase().trim();
        const links = root.backendData.links || [];
        const wifiNets = (root.plasmoidItem && root.plasmoidItem.wifiNetworks) ? root.plasmoidItem.wifiNetworks : [];
        const targetList = [];
        const connectedSsids = {};

        // 1. Connected Networks (Wired or Wireless)
        for (let i = 0; i < links.length; i++) {
            const l = links[i];
            if (l.type === "bridge" || l.name === "lo") continue;

            const isConn = (l.state === "routable" || l.state === "connected") && l.ipv4 && l.ipv4.length > 0;
            if (isConn) {
                let wifiSsid = "";
                let wifiSignal = 100;
                if (l.type === "wlan") {
                    const connWifi = root.wifi && root.wifi.connected;
                    const matchesGlobalWifi = connWifi && (!connWifi.interface || connWifi.interface === l.name);
                    wifiSsid = l.ssid || (matchesGlobalWifi && connWifi.ssid) || "";
                    if (wifiSsid) {
                        connectedSsids[wifiSsid] = true;
                    }
                    if (l.signal && l.signal > 0) {
                        wifiSignal = l.signal;
                    } else if (matchesGlobalWifi && connWifi.signal && connWifi.signal > 0) {
                        wifiSignal = connWifi.signal;
                    }
                }

                const title = (l.type === "ether" ? i18n("Wired connection") : (l.type === "wlan" ? (wifiSsid || l.name) : l.name));
                if (search && !title.toLowerCase().includes(search) && !l.name.toLowerCase().includes(search)) continue;

                let connIcon = "network-wired-activated";
                if (l.type === "wlan") {
                    if (wifiSignal >= 80) connIcon = "network-wireless-connected-100";
                    else if (wifiSignal >= 60) connIcon = "network-wireless-connected-75";
                    else if (wifiSignal >= 40) connIcon = "network-wireless-connected-50";
                    else connIcon = "network-wireless-connected-25";
                } else if (l.type === "wireguard" || l.type === "vpn") {
                    connIcon = "network-vpn";
                }

                targetList.push({
                    key: "conn_" + l.name,
                    section: i18n("Connected"),
                    type: l.type === "wlan" ? "wifi" : "ethernet",
                    name: l.name,
                    title: title,
                    icon: connIcon,
                    isConnected: true,
                    ip: l.ipv4[0] || "",
                    gateway: l.gateway || "",
                    dns: l.dns || [],
                    mac: l.mac || "",
                    mtu: l.mtu || 1500,
                    rx_speed: l.rx_speed || 0,
                    tx_speed: l.tx_speed || 0,
                    security: l.security || "",
                    signal: wifiSignal,
                    statusText: ""
                });
            }
        }

        // 2. Available Wi-Fi Networks
        for (let j = 0; j < wifiNets.length; j++) {
            const w = wifiNets[j];
            if (w.connected || connectedSsids[w.ssid]) continue;

            const ssid = w.ssid || i18n("Hidden Network");
            if (search && !ssid.toLowerCase().includes(search)) continue;

            let sigIcon = "network-wireless-signal-none";
            const sig = w.signal || 50;
            if (sig >= 80) sigIcon = "network-wireless-signal-excellent";
            else if (sig >= 60) sigIcon = "network-wireless-signal-good";
            else if (sig >= 40) sigIcon = "network-wireless-signal-ok";
            else if (sig >= 20) sigIcon = "network-wireless-signal-weak";

            targetList.push({
                key: "wifi_" + ssid,
                section: i18n("Available"),
                type: "wifi",
                name: ssid,
                title: ssid,
                icon: sigIcon,
                isConnected: false,
                ip: "",
                gateway: "",
                dns: [],
                mac: "",
                mtu: 1500,
                rx_speed: 0,
                tx_speed: 0,
                security: w.security || "open",
                signal: sig,
                statusText: ""
            });
        }

        // 3. Disconnected Wired links (unplugged or down)
        for (let k = 0; k < links.length; k++) {
            const l = links[k];
            if (l.type === "bridge" || l.name === "lo" || l.type === "wlan") continue;
            const isConn = (l.state === "routable" || l.state === "connected") && l.ipv4 && l.ipv4.length > 0;
            if (!isConn) {
                const title = (l.type === "ether" ? i18n("Wired connection") : l.name);
                if (search && !title.toLowerCase().includes(search)) continue;

                targetList.push({
                    key: "wire_" + l.name,
                    section: i18n("Available"),
                    type: "ethernet",
                    name: l.name,
                    title: title,
                    icon: "network-wired",
                    isConnected: false,
                    ip: "",
                    gateway: "",
                    dns: [],
                    mac: l.mac || "",
                    mtu: l.mtu || 1500,
                    rx_speed: 0,
                    tx_speed: 0,
                    security: "",
                    signal: 0,
                    statusText: l.state === "no-carrier" ? i18n("Cable unplugged") : i18n("Disconnected")
                });
            }
        }

        // 4. IKEv2/IPsec profiles reported by vpn_status
        for (let v = 0; v < vpnProfiles.length; v++) {
            const profile = vpnProfiles[v];
            if (!profile || !profile.id) continue;

            const title = profile.name || profile.id;
            const gateway = profile.gateway || "";
            if (search && !title.toLowerCase().includes(search) && !gateway.toLowerCase().includes(search)) continue;

            const established = vpnSaLines(profile.id);
            const sa = established.length > 0 ? established[0] : null;
            const anySa = vpnAnySa(profile.id);
            // Only an ESTABLISHED SA reported by vpn_status counts as connected.
            const isEstablished = Boolean(sa);

            const isBusy = Boolean(root.plasmoidItem && root.plasmoidItem.vpnPendingProfileId === profile.id);
            const failure = (root.plasmoidItem
                             && root.plasmoidItem.vpnLastErrorProfileId === profile.id)
                ? root.plasmoidItem.vpnLastError : "";

            // Only claim a mode the backend reported; an older profile may omit it.
            let modeText = "";
            if (profile.mode === "split") {
                modeText = i18n("Split tunnel");
                if (profile.remote_ts && profile.remote_ts.length > 0) {
                    modeText += " · " + profile.remote_ts.join(", ");
                }
            } else if (profile.mode === "full") {
                modeText = i18n("Full tunnel");
            }

            const diagnostics = (root.plasmoidItem
                                 && root.plasmoidItem.vpnDiagnosticsProfileId === profile.id)
                ? (root.plasmoidItem.vpnDiagnosticsEntries || []) : [];

            targetList.push({
                key: "vpn_" + profile.id,
                section: i18n("VPN"),
                type: "vpn",
                name: profile.id,
                title: title,
                icon: isEstablished ? "network-vpn" : "network-vpn-symbolic",
                isConnected: isEstablished,
                ip: sa ? (sa.local_ip || "") : "",
                remoteIp: sa ? (sa.remote_ip || "") : "",
                dns: (sa && sa.dns && sa.dns.length > 0) ? sa.dns : (profile.dns || []),
                modeText: modeText,
                gateway: gateway,
                mac: "",
                mtu: 0,
                rx_speed: 0,
                tx_speed: 0,
                security: "",
                signal: 0,
                vpnId: profile.id,
                vpnBusy: isBusy,
                vpnFailure: failure,
                vpnDiagnostics: diagnostics,
                vpnDiagnosticsLoading: Boolean(root.plasmoidItem && root.plasmoidItem.vpnDiagnosticsLoading
                                               && root.plasmoidItem.vpnDiagnosticsProfileId === profile.id),
                statusText: isEstablished
                    ? i18n("Connected")
                    : (anySa ? anySa.state : i18n("Not connected"))
            });
        }

        const isInteracting = root.hasAnyExpandedItem();

        // Remove obsolete entries (only if no item is currently expanded to prevent delegate disruption)
        if (!isInteracting) {
            for (let m = connectionsModel.count - 1; m >= 0; m--) {
                const k = connectionsModel.get(m).key;
                let found = false;
                for (let t = 0; t < targetList.length; t++) {
                    if (targetList[t].key === k) {
                        found = true;
                        break;
                    }
                }
                if (!found) connectionsModel.remove(m);
            }
        }

        // Synchronize in-place or append new entries
        for (let t = 0; t < targetList.length; t++) {
            const target = targetList[t];
            let existingIdx = -1;
            for (let m = 0; m < connectionsModel.count; m++) {
                if (connectionsModel.get(m).key === target.key) {
                    existingIdx = m;
                    break;
                }
            }

            if (existingIdx !== -1) {
                for (let prop in target) {
                    const current = connectionsModel.get(existingIdx)[prop];
                    const next = target[prop];
                    const same = (Array.isArray(current) && Array.isArray(next))
                        ? JSON.stringify(current) === JSON.stringify(next)
                        : current === next;
                    if (!same) {
                        connectionsModel.setProperty(existingIdx, prop, next);
                    }
                }
            } else if (!isInteracting) {
                if (t < connectionsModel.count) {
                    connectionsModel.insert(t, target);
                } else {
                    connectionsModel.append(target);
                }
            }
        }
    }

    onBackendDataChanged: updateConnectionsModel()

    Connections {
        target: root.plasmoidItem || null
        function onWifiNetworksChanged() {
            root.updateConnectionsModel()
        }
        function onVpnStatusChanged() {
            root.updateConnectionsModel()
        }
        function onVpnDiagnosticsEntriesChanged() {
            root.updateConnectionsModel()
        }
        function onVpnLastErrorChanged() {
            root.updateConnectionsModel()
        }
        function onVpnPendingProfileIdChanged() {
            root.updateConnectionsModel()
        }
    }

    Component.onCompleted: {
        updateConnectionsModel()
    }

    ColumnLayout {
        anchors.fill: parent
        spacing: Kirigami.Units.smallSpacing

        // 1. TOP TOOLBAR (Wi-Fi switch, search field, scan button, flush DNS, configure)
        Toolbar {
            id: toolbar
            Layout.fillWidth: true
            Layout.leftMargin: Kirigami.Units.smallSpacing
            Layout.rightMargin: Kirigami.Units.smallSpacing
            Layout.topMargin: Kirigami.Units.smallSpacing / 2

            wifiAvailable: Boolean(root.plasmoidItem && (root.plasmoidItem.wifiHardwarePresent || (root.wifi && root.wifi.available)))
            wifiEnabled: Boolean(root.plasmoidItem && root.plasmoidItem.wifiRadioOn)
            vpnAvailable: root.vpnInstalled

            onSearchTextChanged: root.updateConnectionsModel()
            onRefreshRequested: {
                if (root.plasmoidItem) {
                    root.plasmoidItem.refreshStatus();
                    root.plasmoidItem.scanWifi();
                    root.plasmoidItem.refreshVpnStatus();
                }
            }
            onFlushDnsRequested: {
                if (root.plasmoidItem) {
                    root.plasmoidItem.flushDns();
                }
            }
            onConfigureRequested: {
                if (root.plasmoidItem) {
                    root.plasmoidItem.openSettings();
                }
            }
            onAddVpnRequested: root.openVpnEditor("")
        }

        // Inline Notification Banner
        Kirigami.InlineMessage {
            id: bannerMsg
            Layout.fillWidth: true
            Layout.margins: Kirigami.Units.smallSpacing
            visible: (root.plasmoidItem && root.plasmoidItem.actionMessage.length > 0) || false
            text: root.plasmoidItem ? root.plasmoidItem.actionMessage : ""
            type: (root.plasmoidItem && root.plasmoidItem.actionIsError) ? Kirigami.MessageType.Error : Kirigami.MessageType.Positive
            showCloseButton: true
            onVisibleChanged: {
                if (!visible && root.plasmoidItem) root.plasmoidItem.actionMessage = "";
            }
        }

        // strongSwan availability is reported by the backend, never assumed
        Kirigami.InlineMessage {
            Layout.fillWidth: true
            Layout.margins: Kirigami.Units.smallSpacing
            visible: !root.vpnInstalled || root.vpnServiceError.length > 0 || root.vpnStatusError.length > 0
            type: Kirigami.MessageType.Warning
            text: {
                if (!root.vpnInstalled) {
                    return i18n("strongSwan is not installed. Install the strongswan package to manage IPsec tunnels.");
                }
                if (!root.plasmoidItem || !root.plasmoidItem.vpnServiceActive) {
                    return i18n("strongSwan is not running. Enable strongswan.service to list tunnels.");
                }
                if (root.vpnServiceError.length > 0) {
                    return root.vpnServiceError;
                }
                if (root.vpnStatusError.length > 0) {
                    return root.vpnStatusError;
                }
                return "";
            }
            showCloseButton: false
        }

        // 2. MAIN UNIFIED CONNECTION LIST (matches official plasma-nm)
        PlasmaComponents3.ScrollView {
            Layout.fillWidth: true
            Layout.fillHeight: true
            PlasmaComponents3.ScrollBar.horizontal.policy: PlasmaComponents3.ScrollBar.AlwaysOff

            ListView {
                id: listView
                anchors.fill: parent
                clip: true
                spacing: 0
                boundsBehavior: Flickable.StopAtBounds

                model: connectionsModel

                section.property: "section"
                section.delegate: PlasmaExtras.ListSectionHeader {
                    width: listView.width
                    text: section
                }

                delegate: ConnectionItem {
                    width: listView.width
                    fullRepresentation: root
                    itemKey: model.key
                    itemData: ({
                        key: model.key,
                        type: model.type,
                        name: model.name,
                        title: model.title,
                        icon: model.icon,
                        isConnected: model.isConnected,
                        ip: model.ip,
                        remoteIp: model.remoteIp,
                        gateway: model.gateway,
                        dns: model.dns,
                        modeText: model.modeText,
                        mac: model.mac,
                        mtu: model.mtu,
                        rx_speed: model.rx_speed,
                        tx_speed: model.tx_speed,
                        security: model.security,
                        signal: model.signal,
                        statusText: model.statusText,
                        vpnId: model.vpnId,
                        vpnBusy: model.vpnBusy,
                        vpnFailure: model.vpnFailure,
                        vpnDiagnostics: model.vpnDiagnostics,
                        vpnDiagnosticsLoading: model.vpnDiagnosticsLoading
                    })

                    onConnectRequested: (type, name, password) => {
                        if (!root.plasmoidItem) {
                            return;
                        }
                        if (type === "vpn") {
                            const profile = root.plasmoidItem.vpnProfileById(name);
                            root.plasmoidItem.connectVpn(name, profile ? profile.name : name);
                        } else if (type === "wifi") {
                            root.plasmoidItem.connectWifi(name, password);
                        } else {
                            root.plasmoidItem.executeLinkAction("connect", name);
                        }
                    }
                    onDisconnectRequested: (type, name) => {
                        if (!root.plasmoidItem) {
                            return;
                        }
                        if (type === "vpn") {
                            const profile = root.plasmoidItem.vpnProfileById(name);
                            root.plasmoidItem.disconnectVpn(name, profile ? profile.name : name);
                        } else if (type === "wifi") {
                            root.plasmoidItem.disconnectWifi(name);
                        } else {
                            root.plasmoidItem.executeLinkAction("disconnect", name);
                        }
                    }
                    onActionRequested: (action, name) => {
                        if (root.plasmoidItem) root.plasmoidItem.executeLinkAction(action, name);
                    }
                    onConfigureRequested: {
                        if (root.plasmoidItem) root.plasmoidItem.openSettings();
                    }
                    onVpnDiagnosticsRequested: profileId => {
                        if (root.plasmoidItem && profileId) {
                            root.plasmoidItem.loadVpnDiagnostics(profileId);
                        }
                    }
                    onVpnEditRequested: profileId => root.openVpnEditor(profileId)
                    onVpnDeleteRequested: profileId => root.confirmVpnDelete(profileId)
                    isBusy: Boolean(model.vpnBusy)
                }

                // Placeholder when list is empty
                PlasmaExtras.PlaceholderMessage {
                    anchors.centerIn: parent
                    width: parent.width - (Kirigami.Units.largeSpacing * 4)
                    visible: listView.count === 0
                    iconName: "network-wireless-off"
                    text: toolbar.searchText.length > 0 ? i18n("No matches") : i18n("No available connections")
                }
            }
        }
    }

    function openVpnEditor(profileId) {
        vpnEditor.resetFromProfile(profileId ? (root.plasmoidItem ? root.plasmoidItem.vpnProfileById(profileId) : null) : null);
        if (root.plasmoidItem) {
            root.plasmoidItem.refreshVpnCertificates();
        }
        vpnEditor.open();
    }

    function confirmVpnDelete(profileId) {
        if (!profileId) {
            return;
        }
        vpnDeleteDialog.profileId = profileId;
        const profile = root.plasmoidItem ? root.plasmoidItem.vpnProfileById(profileId) : null;
        vpnDeleteDialog.profileName = profile ? (profile.name || profileId) : profileId;
        vpnDeleteDialog.open();
    }

    PlasmaComponents3.Dialog {
        id: vpnEditor

        property string editingId: ""
        property bool fieldEnabled: true
        property string fieldName: ""
        property string fieldGateway: ""
        property string fieldServerId: ""
        property string fieldAuth: "cert"
        property string fieldCertId: ""
        property string fieldCaId: ""
        property string fieldLocalId: ""
        property string fieldEapId: ""
        property string fieldEapSecret: ""
        property string fieldIke: "aes256-sha256-modp2048"
        property string fieldEsp: "aes256-sha256"
        property string fieldMode: "full"
        property string fieldSubnets: ""
        property string fieldDns: ""
        property string fieldDpd: "30s"
        property bool fieldAlwaysOn: false
        property bool detailsReported: true

        readonly property var personalCerts: (root.plasmoidItem && root.plasmoidItem.vpnCertificates.personal) ? root.plasmoidItem.vpnCertificates.personal : []
        readonly property var caCerts: (root.plasmoidItem && root.plasmoidItem.vpnCertificates.ca) ? root.plasmoidItem.vpnCertificates.ca : []
        readonly property bool serverIdMissing: fieldServerId.trim().length === 0
        readonly property bool caMissing: fieldCaId.length === 0
        readonly property bool certMissing: fieldCertId.length === 0
        readonly property bool subnetsMissing: fieldMode === "split" && splitList(fieldSubnets).length === 0

        function resetFromProfile(profile) {
            if (!profile) {
                editingId = "";
                fieldEnabled = true;
                fieldName = "";
                fieldGateway = "";
                fieldServerId = "";
                fieldAuth = "cert";
                fieldCertId = "";
                fieldCaId = "";
                fieldLocalId = "";
                fieldEapId = "";
                fieldEapSecret = "";
                fieldIke = "aes256-sha256-modp2048";
                fieldEsp = "aes256-sha256";
                fieldMode = "full";
                fieldSubnets = "";
                fieldDns = "";
                fieldDpd = "30s";
                fieldAlwaysOn = false;
            } else {
                editingId = profile.id || "";
                // vpn_status may list a profile without its fields; the editor
                // then starts empty instead of pretending to have loaded it.
                detailsReported = Boolean(profile.gateway && profile.server_id);
                fieldEnabled = profile.enabled !== false;
                fieldName = profile.name || profile.id || "";
                fieldGateway = profile.gateway || "";
                fieldServerId = profile.server_id || "";
                fieldAuth = profile.auth === "eap-tls" ? "eap-tls" : "cert";
                fieldCertId = profile.cert_id || "";
                fieldCaId = profile.ca_id || "";
                fieldLocalId = profile.local_id || "";
                fieldEapId = profile.eap_id || "";
                fieldEapSecret = "";
                fieldIke = profile.proposals_ike || "aes256-sha256-modp2048";
                fieldEsp = profile.proposals_esp || "aes256-sha256";
                fieldMode = profile.mode === "split" ? "split" : "full";
                fieldSubnets = (profile.remote_ts || []).join(", ");
                fieldDns = (profile.dns || []).join(", ");
                fieldDpd = profile.dpd_delay || "30s";
                fieldAlwaysOn = Boolean(profile.always_on);
            }
            syncControls();
        }

        function certIndex(certs, id) {
            for (let i = 0; i < certs.length; i++) {
                if (certs[i] && certs[i].id === id) {
                    return i;
                }
            }
            return -1;
        }

        function syncCertSelections() {
            certCombo.currentIndex = certIndex(personalCerts, fieldCertId);
            caCombo.currentIndex = certIndex(caCerts, fieldCaId);
        }

        function syncControls() {
            nameField.text = fieldName;
            gatewayField.text = fieldGateway;
            serverIdField.text = fieldServerId;
            localIdField.text = fieldLocalId;
            eapIdField.text = fieldEapId;
            eapSecretField.text = fieldEapSecret;
            ikeField.text = fieldIke;
            espField.text = fieldEsp;
            subnetsField.text = fieldSubnets;
            dnsField.text = fieldDns;
            dpdField.text = fieldDpd;
            authCertRadio.checked = fieldAuth === "cert";
            authEapRadio.checked = fieldAuth === "eap-tls";
            modeFullRadio.checked = fieldMode === "full";
            modeSplitRadio.checked = fieldMode === "split";
            alwaysOnCheck.checked = fieldAlwaysOn;
            syncCertSelections();
        }

        function submit() {
            if (!root.plasmoidItem) {
                return;
            }
            const job = {
                id: editingId,
                name: fieldName.trim(),
                enabled: fieldEnabled,
                gateway: fieldGateway.trim(),
                server_id: fieldServerId.trim(),
                auth: fieldAuth,
                local_id: fieldLocalId.trim(),
                cert_id: fieldCertId,
                ca_id: fieldCaId,
                eap_id: fieldAuth === "eap-tls" ? fieldEapId.trim() : "",
                proposals_ike: fieldIke.trim(),
                proposals_esp: fieldEsp.trim(),
                mode: fieldMode,
                remote_ts: fieldMode === "split" ? splitList(fieldSubnets) : [],
                dns: splitList(fieldDns),
                dpd_delay: fieldDpd.trim(),
                always_on: fieldAlwaysOn
            };
            const secret = fieldAuth === "eap-tls" ? fieldEapSecret : "";
            if (root.plasmoidItem.saveVpnProfile(job, secret)) {
                fieldEapSecret = "";
                close();
            }
        }

        title: editingId ? i18n("Edit VPN Profile") : i18n("New VPN Profile")
        modal: true
        width: Kirigami.Units.gridUnit * 26
        height: Math.min(root.height - Kirigami.Units.gridUnit * 4, content.implicitHeight + Kirigami.Units.gridUnit * 6)
        onOpened: syncControls()

        Connections {
            target: root.plasmoidItem || null
            function onVpnCertificatesChanged() {
                vpnEditor.syncCertSelections()
            }
        }

        PlasmaComponents3.ScrollView {
            anchors.fill: parent
            PlasmaComponents3.ScrollBar.horizontal.policy: PlasmaComponents3.ScrollBar.AlwaysOff

            ColumnLayout {
                id: content
                width: vpnEditor.width - Kirigami.Units.largeSpacing * 2
                spacing: Kirigami.Units.smallSpacing

                PlasmaComponents3.Label {
                    Layout.fillWidth: true
                    text: i18n("Connection")
                    font.bold: true
                }

                PlasmaComponents3.Label {
                    Layout.fillWidth: true
                    visible: vpnEditor.editingId.length > 0 && !vpnEditor.detailsReported
                    text: i18n("vpn_status did not report the settings of this profile, so the fields start empty. Filling them in replaces the stored profile.")
                    color: Kirigami.Theme.neutralTextColor
                    wrapMode: Text.WordWrap
                    font.pointSize: Kirigami.Theme.smallFont.pointSize
                }

                PlasmaComponents3.TextField {
                    id: nameField
                    Layout.fillWidth: true
                    placeholderText: i18n("Profile name")
                    onTextEdited: vpnEditor.fieldName = text
                }

                PlasmaComponents3.TextField {
                    id: gatewayField
                    Layout.fillWidth: true
                    placeholderText: i18n("Gateway (vpn.example.com)")
                    onTextEdited: vpnEditor.fieldGateway = text
                }

                PlasmaComponents3.TextField {
                    id: serverIdField
                    Layout.fillWidth: true
                    placeholderText: i18n("Server identity (required)")
                    onTextEdited: vpnEditor.fieldServerId = text
                }

                PlasmaComponents3.Label {
                    Layout.fillWidth: true
                    visible: vpnEditor.serverIdMissing
                    text: i18n("Server identity is required: without it the server certificate is not checked and the tunnel could be redirected to an impostor.")
                    color: Kirigami.Theme.neutralTextColor
                    wrapMode: Text.WordWrap
                    font.pointSize: Kirigami.Theme.smallFont.pointSize
                }

                PlasmaComponents3.TextField {
                    id: localIdField
                    Layout.fillWidth: true
                    placeholderText: i18n("Local identity (optional)")
                    onTextEdited: vpnEditor.fieldLocalId = text
                }

                PlasmaComponents3.Label {
                    Layout.fillWidth: true
                    Layout.topMargin: Kirigami.Units.smallSpacing
                    text: i18n("Authentication")
                    font.bold: true
                }

                RowLayout {
                    spacing: Kirigami.Units.smallSpacing
                    PlasmaComponents3.RadioButton {
                        id: authCertRadio
                        text: i18n("Client certificate")
                        onClicked: vpnEditor.fieldAuth = "cert"
                    }
                    PlasmaComponents3.RadioButton {
                        id: authEapRadio
                        text: i18n("EAP-TLS")
                        onClicked: vpnEditor.fieldAuth = "eap-tls"
                    }
                }

                PlasmaComponents3.Label {
                    Layout.fillWidth: true
                    text: i18n("Client certificate")
                    color: Kirigami.Theme.disabledTextColor
                    font.pointSize: Kirigami.Theme.smallFont.pointSize
                }

                PlasmaComponents3.ComboBox {
                    id: certCombo
                    Layout.fillWidth: true
                    enabled: vpnEditor.personalCerts.length > 0
                    model: vpnEditor.personalCerts
                    textRole: "subject"
                    valueRole: "id"
                    displayText: currentIndex >= 0
                        ? currentText
                        : (vpnEditor.personalCerts.length > 0 ? i18n("Select a client certificate…") : i18n("No client certificates available"))
                    onActivated: vpnEditor.fieldCertId = currentValue
                }

                PlasmaComponents3.Label {
                    Layout.fillWidth: true
                    text: i18n("Certificate authority")
                    color: Kirigami.Theme.disabledTextColor
                    font.pointSize: Kirigami.Theme.smallFont.pointSize
                }

                PlasmaComponents3.ComboBox {
                    id: caCombo
                    Layout.fillWidth: true
                    enabled: vpnEditor.caCerts.length > 0
                    model: vpnEditor.caCerts
                    textRole: "subject"
                    valueRole: "id"
                    displayText: currentIndex >= 0
                        ? currentText
                        : (vpnEditor.caCerts.length > 0 ? i18n("Select a CA certificate…") : i18n("No CA certificates available"))
                    onActivated: vpnEditor.fieldCaId = currentValue
                }

                PlasmaComponents3.Label {
                    Layout.fillWidth: true
                    visible: vpnEditor.caMissing
                    text: i18n("A CA certificate is required: without it the server is not authenticated.")
                    color: Kirigami.Theme.neutralTextColor
                    wrapMode: Text.WordWrap
                    font.pointSize: Kirigami.Theme.smallFont.pointSize
                }

                PlasmaComponents3.Label {
                    Layout.fillWidth: true
                    visible: vpnEditor.certMissing
                    text: i18n("Choose a client certificate. Import certificates first if the list is empty.")
                    color: Kirigami.Theme.neutralTextColor
                    wrapMode: Text.WordWrap
                    font.pointSize: Kirigami.Theme.smallFont.pointSize
                }

                PlasmaComponents3.TextField {
                    id: eapIdField
                    Layout.fillWidth: true
                    visible: vpnEditor.fieldAuth === "eap-tls"
                    placeholderText: i18n("EAP identity (optional)")
                    onTextEdited: vpnEditor.fieldEapId = text
                }

                PlasmaComponents3.TextField {
                    id: eapSecretField
                    Layout.fillWidth: true
                    visible: vpnEditor.fieldAuth === "eap-tls"
                    placeholderText: i18n("EAP secret (empty keeps the stored one)")
                    echoMode: TextInput.Password
                    onTextEdited: vpnEditor.fieldEapSecret = text
                }

                PlasmaComponents3.Label {
                    Layout.fillWidth: true
                    Layout.topMargin: Kirigami.Units.smallSpacing
                    text: i18n("Proposals")
                    font.bold: true
                }

                PlasmaComponents3.TextField {
                    id: ikeField
                    Layout.fillWidth: true
                    placeholderText: i18n("IKE proposal (aes256-sha256-modp2048)")
                    onTextEdited: vpnEditor.fieldIke = text
                }

                PlasmaComponents3.TextField {
                    id: espField
                    Layout.fillWidth: true
                    placeholderText: i18n("ESP proposal (aes256-sha256)")
                    onTextEdited: vpnEditor.fieldEsp = text
                }

                PlasmaComponents3.Label {
                    Layout.fillWidth: true
                    Layout.topMargin: Kirigami.Units.smallSpacing
                    text: i18n("Traffic")
                    font.bold: true
                }

                RowLayout {
                    spacing: Kirigami.Units.smallSpacing
                    PlasmaComponents3.RadioButton {
                        id: modeFullRadio
                        text: i18n("Full tunnel")
                        onClicked: vpnEditor.fieldMode = "full"
                    }
                    PlasmaComponents3.RadioButton {
                        id: modeSplitRadio
                        text: i18n("Split tunnel")
                        onClicked: vpnEditor.fieldMode = "split"
                    }
                }

                PlasmaComponents3.TextField {
                    id: subnetsField
                    Layout.fillWidth: true
                    visible: vpnEditor.fieldMode === "split"
                    placeholderText: i18n("Subnets (10.0.0.0/8, 192.168.1.0/24)")
                    onTextEdited: vpnEditor.fieldSubnets = text
                }

                PlasmaComponents3.Label {
                    Layout.fillWidth: true
                    visible: vpnEditor.subnetsMissing
                    text: i18n("A split tunnel needs at least one subnet.")
                    color: Kirigami.Theme.neutralTextColor
                    wrapMode: Text.WordWrap
                    font.pointSize: Kirigami.Theme.smallFont.pointSize
                }

                PlasmaComponents3.TextField {
                    id: dnsField
                    Layout.fillWidth: true
                    placeholderText: i18n("DNS servers (optional, 10.0.0.53)")
                    onTextEdited: vpnEditor.fieldDns = text
                }

                PlasmaComponents3.TextField {
                    id: dpdField
                    Layout.fillWidth: true
                    placeholderText: i18n("Dead peer detection delay (30s)")
                    onTextEdited: vpnEditor.fieldDpd = text
                }

                PlasmaComponents3.CheckBox {
                    id: alwaysOnCheck
                    text: i18n("Always On")
                    onToggled: vpnEditor.fieldAlwaysOn = checked
                }

                Item { Layout.preferredHeight: Kirigami.Units.smallSpacing }
            }
        }

        footer: PlasmaComponents3.DialogButtonBox {
            PlasmaComponents3.Button {
                text: i18n("Cancel")
                onClicked: vpnEditor.close()
            }
            PlasmaComponents3.Button {
                text: i18n("Save")
                icon.name: "document-save"
                enabled: !vpnEditor.serverIdMissing && !vpnEditor.caMissing
                         && !vpnEditor.certMissing && !vpnEditor.subnetsMissing
                         && vpnEditor.fieldName.trim().length > 0
                         && vpnEditor.fieldGateway.trim().length > 0
                onClicked: vpnEditor.submit()
            }
        }
    }

    PlasmaComponents3.Dialog {
        id: vpnDeleteDialog

        property string profileId: ""
        property string profileName: ""

        title: i18n("Delete VPN Profile")
        modal: true
        width: Kirigami.Units.gridUnit * 20

        PlasmaComponents3.Label {
            anchors.fill: parent
            text: i18n("Delete the profile \"%1\"? Its files are removed from strongSwan.", vpnDeleteDialog.profileName)
            wrapMode: Text.WordWrap
        }

        footer: PlasmaComponents3.DialogButtonBox {
            PlasmaComponents3.Button {
                text: i18n("Delete")
                icon.name: "edit-delete"
                onClicked: {
                    if (root.plasmoidItem && vpnDeleteDialog.profileId) {
                        root.plasmoidItem.deleteVpnProfile(vpnDeleteDialog.profileId);
                    }
                    vpnDeleteDialog.close();
                }
            }
            PlasmaComponents3.Button {
                text: i18n("Cancel")
                onClicked: vpnDeleteDialog.close()
            }
        }
    }
}
