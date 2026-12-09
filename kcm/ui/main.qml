import QtQuick
import QtQuick.Layouts
import QtQuick.Controls as QQC2
import org.kde.kirigami as Kirigami
import org.kde.coreaddons as KCoreAddons
import org.kde.kquickcontrolsaddons as KQuickControlsAddons

Kirigami.Page {
    id: root

    title: i18n("Network, VPN & Certificates")
    Kirigami.Theme.colorSet: Kirigami.Theme.Window

    implicitWidth: Kirigami.Units.gridUnit * 48
    implicitHeight: Kirigami.Units.gridUnit * 32

    KQuickControlsAddons.Clipboard {
        id: clipboard
    }

    readonly property var backendData: (typeof kcm !== "undefined" && kcm.backendData) ? kcm.backendData : ({})
    readonly property var links: backendData.links || []
    readonly property var wifi: backendData.wifi || ({ available: false })
    readonly property var wifiNets: (typeof kcm !== "undefined" && kcm.wifiNetworks) ? kcm.wifiNetworks : []

    // Top notification message
    header: Kirigami.InlineMessage {
        id: importFeedback
        position: Kirigami.InlineMessage.Header
        visible: (typeof kcm !== "undefined" && kcm.bannerMessage && kcm.bannerMessage.length > 0) || false
        text: (typeof kcm !== "undefined" && kcm.bannerMessage) ? kcm.bannerMessage : ""
        type: (typeof kcm !== "undefined" && kcm.bannerIsError) ? Kirigami.MessageType.Error : Kirigami.MessageType.Positive
        showCloseButton: true
    }

    ListModel {
        id: connectionsModel
    }

    function updateConnectionsModel() {
        const search = searchField.text.toLowerCase().trim();
        const targetList = [];
        const connectedSsids = {};

        // 1. Connected Networks
        for (let i = 0; i < root.links.length; i++) {
            const l = root.links[i];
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

                const rx = l.rx_speed || 0;
                const tx = l.tx_speed || 0;
                const speedStr = i18nc("Download and upload rates in some unit per second", "↓ %1/s, ↑ %2/s",
                    KCoreAddons.Format.formatByteSize(rx),
                    KCoreAddons.Format.formatByteSize(tx));

                targetList.push({
                    key: "conn_" + l.name,
                    section: i18n("Connected"),
                    type: l.type === "wlan" ? "wifi" : "ethernet",
                    name: l.name,
                    title: title,
                    subtitle: (l.ipv4 && l.ipv4[0] ? l.ipv4[0] + " • " : "") + speedStr,
                    icon: connIcon,
                    isConnected: true,
                    ip: (l.ipv4 && l.ipv4[0]) || "",
                    ipv4_all: (l.ipv4 && l.ipv4.join(", ")) || "",
                    gateway: l.gateway || "",
                    dns: (l.dns && l.dns.join(", ")) || "",
                    mac: l.mac || "",
                    mtu: l.mtu || 1500,
                    rx_speed: rx,
                    tx_speed: tx,
                    speed_text: speedStr,
                    security: l.security || "",
                    signal: wifiSignal,
                    statusText: l.state || i18n("Connected")
                });
            }
        }

        // 2. Available Wi-Fi Networks
        for (let j = 0; j < root.wifiNets.length; j++) {
            const w = root.wifiNets[j];
            if (w.connected || connectedSsids[w.ssid]) continue;
            const ssid = w.ssid || i18n("Hidden Network");
            if (search && !ssid.toLowerCase().includes(search)) continue;

            let sigIcon = "network-wireless-signal-none";
            const sig = w.signal || 50;
            if (sig >= 80) sigIcon = "network-wireless-signal-excellent";
            else if (sig >= 60) sigIcon = "network-wireless-signal-good";
            else if (sig >= 40) sigIcon = "network-wireless-signal-ok";
            else if (sig >= 20) sigIcon = "network-wireless-signal-weak";

            const secStr = (w.security && w.security !== "open" && w.security !== "none") ? w.security.toUpperCase() : i18n("Open");

            targetList.push({
                key: "wifi_" + ssid,
                section: i18n("Available"),
                type: "wifi",
                name: ssid,
                title: ssid,
                subtitle: secStr + " • %" + sig,
                icon: sigIcon,
                isConnected: false,
                ip: "",
                ipv4_all: "",
                gateway: "",
                dns: "",
                mac: "",
                mtu: 1500,
                rx_speed: 0,
                tx_speed: 0,
                speed_text: "",
                security: w.security || "open",
                signal: sig,
                statusText: i18n("Available")
            });
        }

        // 3. Disconnected / Other Interfaces
        for (let k = 0; k < root.links.length; k++) {
            const l = root.links[k];
            if (l.type === "bridge" || l.name === "lo" || l.type === "wlan") continue;
            const isConn = (l.state === "routable" || l.state === "connected") && l.ipv4 && l.ipv4.length > 0;
            if (!isConn) {
                const title = (l.type === "ether" ? i18n("Wired connection") : l.name);
                if (search && !title.toLowerCase().includes(search)) continue;

                targetList.push({
                    key: "wire_" + l.name,
                    section: i18n("Other Connections"),
                    type: "ethernet",
                    name: l.name,
                    title: title,
                    subtitle: l.state === "no-carrier" ? i18n("Cable unplugged") : i18n("Disconnected"),
                    icon: "network-wired",
                    isConnected: false,
                    ip: "",
                    ipv4_all: "",
                    gateway: "",
                    dns: "",
                    mac: l.mac || "",
                    mtu: l.mtu || 1500,
                    rx_speed: 0,
                    tx_speed: 0,
                    speed_text: "",
                    security: "",
                    signal: 0,
                    statusText: l.state === "no-carrier" ? i18n("Cable unplugged") : i18n("Disconnected")
                });
            }
        }

        // Remove obsolete items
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

        // Synchronize in-place or append new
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
                    if (connectionsModel.get(existingIdx)[prop] !== target[prop]) {
                        connectionsModel.setProperty(existingIdx, prop, target[prop]);
                    }
                }
            } else {
                if (t < connectionsModel.count) {
                    connectionsModel.insert(t, target);
                } else {
                    connectionsModel.append(target);
                }
            }
        }

        // Ensure a valid selection if none
        if (connectionView.currentIndex === -1 && connectionsModel.count > 0) {
            connectionView.currentIndex = 0;
        }
    }

    Connections {
        target: (typeof kcm !== "undefined") ? kcm : null

        function onVpnSaveFinished(ok, savedId) {
            if (!ok) {
                return;
            }
            profileEditor.eapSecret = "";
            profileEditor.close();
        }
    }

    onBackendDataChanged: updateConnectionsModel()
    onWifiNetsChanged: updateConnectionsModel()

    Component.onCompleted: updateConnectionsModel()

    // One KCM page holds two pages: the interface list and the VPN profiles. They need
    // different lists and detail views, so a tab bar switches between two dual-pane views.
    QQC2.TabBar {
        id: pageTabs
        anchors {
            top: parent.top
            left: parent.left
            right: parent.right
        }

        QQC2.TabButton {
            text: i18n("Network")
        }

        QQC2.TabButton {
            text: {
                const established = (typeof kcm !== "undefined" && kcm.vpnSummary && kcm.vpnSummary.established)
                    ? Number(kcm.vpnSummary.established)
                    : 0;
                return established > 0 ? i18n("VPN (%1)", established) : i18n("VPN");
            }
        }

        onCurrentIndexChanged: {
            if (currentIndex === 1 && typeof kcm !== "undefined") {
                kcm.refreshVpn();
                vpnPane.loadSelectedDiagnostics();
            }
        }
    }

    // PAGE 1: Network — dual-pane layout matching official plasma-nm
    RowLayout {
        anchors.fill: parent
        anchors.topMargin: pageTabs.height
        visible: pageTabs.currentIndex === 0
        spacing: Kirigami.Units.largeSpacing

        // ==========================================
        // LEFT PANE: Connection List & Action Bar
        // ==========================================
        Item {
            id: leftPanel
            Layout.fillHeight: true
            Layout.preferredWidth: Kirigami.Units.gridUnit * 15
            Layout.minimumWidth: Kirigami.Units.gridUnit * 13

            Kirigami.SearchField {
                id: searchField
                anchors {
                    left: parent.left
                    right: parent.right
                    top: parent.top
                }
                placeholderText: i18n("Search…")
                onTextChanged: root.updateConnectionsModel()
            }

            QQC2.ScrollView {
                id: scrollView
                Kirigami.StyleHints.showFramedBackground: true
                anchors {
                    top: searchField.bottom
                    topMargin: Kirigami.Units.smallSpacing
                    bottom: leftBottomBar.top
                    bottomMargin: Kirigami.Units.smallSpacing
                    left: parent.left
                    right: parent.right
                }

                ListView {
                    id: connectionView
                    clip: true
                    boundsBehavior: Flickable.StopAtBounds
                    model: connectionsModel

                    section.property: "section"
                    section.delegate: Kirigami.ListSectionHeader {
                        text: section
                        width: connectionView.width
                    }

                    delegate: QQC2.ItemDelegate {
                        width: connectionView.width
                        highlighted: connectionView.currentIndex === index
                        onClicked: connectionView.currentIndex = index

                        contentItem: RowLayout {
                            spacing: Kirigami.Units.smallSpacing

                            Kirigami.Icon {
                                source: model.icon
                                Layout.preferredWidth: Kirigami.Units.iconSizes.medium
                                Layout.preferredHeight: Kirigami.Units.iconSizes.medium
                            }

                            ColumnLayout {
                                Layout.fillWidth: true
                                spacing: 1

                                QQC2.Label {
                                    text: model.title
                                    font.weight: model.isConnected ? Font.DemiBold : Font.Normal
                                    elide: Text.ElideRight
                                    Layout.fillWidth: true
                                }

                                QQC2.Label {
                                    text: model.subtitle
                                    font: Kirigami.Theme.smallFont
                                    color: Kirigami.Theme.disabledTextColor
                                    elide: Text.ElideRight
                                    Layout.fillWidth: true
                                }
                            }
                        }
                    }

                    // Empty Placeholder
                    Kirigami.PlaceholderMessage {
                        anchors.centerIn: parent
                        width: parent.width - (Kirigami.Units.largeSpacing * 2)
                        visible: connectionView.count === 0
                        icon.name: "network-wireless-off"
                        text: searchField.text.length > 0 ? i18n("No matches") : i18n("No available connections")
                    }
                }
            }

            // Bottom Toolbar of Left Panel
            RowLayout {
                id: leftBottomBar
                anchors {
                    bottom: parent.bottom
                    left: parent.left
                    right: parent.right
                }
                spacing: Kirigami.Units.smallSpacing

                QQC2.ToolButton {
                    icon.name: "view-refresh"
                    display: QQC2.AbstractButton.IconOnly
                    QQC2.ToolTip.text: i18n("Scan / Refresh")
                    QQC2.ToolTip.visible: hovered
                    onClicked: {
                        if (typeof kcm !== "undefined") {
                            kcm.refreshStatus();
                            kcm.scanWifi();
                        }
                    }
                }

                QQC2.ToolButton {
                    icon.name: "edit-clear-history"
                    display: QQC2.AbstractButton.IconOnly
                    QQC2.ToolTip.text: i18n("Flush DNS Cache")
                    QQC2.ToolTip.visible: hovered
                    onClicked: {
                        if (typeof kcm !== "undefined") kcm.flushDns();
                    }
                }

                Item { Layout.fillWidth: true }

                QQC2.Switch {
                    id: wifiToggle
                    visible: Boolean(root.wifi && root.wifi.available)
                    checked: Boolean(root.wifi && root.wifi.available)
                    display: QQC2.AbstractButton.IconOnly
                    icon.name: checked ? "network-wireless-on" : "network-wireless-off"
                    QQC2.ToolTip.text: i18n("Enable Wi-Fi")
                    QQC2.ToolTip.visible: hovered
                    onToggled: {
                        const iface = (root.wifi && root.wifi.primary_interface) ? root.wifi.primary_interface : "wlan0";
                        if (typeof kcm !== "undefined") {
                            kcm.executeLinkAction(checked ? "connect" : "disconnect", iface);
                        }
                    }
                }
            }
        }

        // ==========================================
        // RIGHT PANE: Details & Configuration View
        // ==========================================
        Item {
            id: rightPanel
            Layout.fillWidth: true
            Layout.fillHeight: true

            readonly property var selectedItem: (connectionView.currentIndex >= 0 && connectionView.currentIndex < connectionsModel.count)
                ? connectionsModel.get(connectionView.currentIndex)
                : null

            QQC2.ScrollView {
                anchors.fill: parent
                contentWidth: availableWidth
                clip: true

                ColumnLayout {
                    width: parent.width
                    spacing: Kirigami.Units.largeSpacing

                    Kirigami.InlineMessage {
                        Layout.fillWidth: true
                        Layout.leftMargin: Kirigami.Units.largeSpacing
                        Layout.rightMargin: Kirigami.Units.largeSpacing
                        Layout.topMargin: Kirigami.Units.largeSpacing
                        visible: typeof kcm !== "undefined" && Boolean(kcm.statusError) && kcm.statusError.length > 0
                        type: Kirigami.MessageType.Error
                        text: i18n("Network status unavailable: %1", (typeof kcm !== "undefined" && kcm.statusError) ? kcm.statusError : "")
                    }

                    // 1. Connection Header & Actions
                    RowLayout {
                        Layout.fillWidth: true
                        Layout.leftMargin: Kirigami.Units.largeSpacing
                        Layout.rightMargin: Kirigami.Units.largeSpacing
                        Layout.topMargin: Kirigami.Units.largeSpacing
                        spacing: Kirigami.Units.largeSpacing
                        visible: rightPanel.selectedItem !== null

                        Kirigami.Icon {
                            source: rightPanel.selectedItem ? rightPanel.selectedItem.icon : ""
                            Layout.preferredWidth: Kirigami.Units.iconSizes.huge
                            Layout.preferredHeight: Kirigami.Units.iconSizes.huge
                            Layout.alignment: Qt.AlignVCenter
                        }

                        ColumnLayout {
                            Layout.fillWidth: true
                            spacing: Kirigami.Units.smallSpacing

                            QQC2.Label {
                                text: rightPanel.selectedItem ? rightPanel.selectedItem.title : ""
                                font.pointSize: Kirigami.Theme.defaultFont.pointSize * 1.3
                                font.weight: Font.Bold
                                elide: Text.ElideRight
                                Layout.fillWidth: true
                            }

                            QQC2.Label {
                                text: {
                                    if (!rightPanel.selectedItem) return "";
                                    const eng = root.backendData.backend || "systemd-networkd";
                                    return rightPanel.selectedItem.statusText + " • " + eng;
                                }
                                color: (rightPanel.selectedItem && rightPanel.selectedItem.isConnected)
                                    ? Kirigami.Theme.positiveTextColor
                                    : Kirigami.Theme.disabledTextColor
                                font.pointSize: Kirigami.Theme.smallFont.pointSize
                                Layout.fillWidth: true
                            }

                            // Action buttons
                            Flow {
                                Layout.fillWidth: true
                                spacing: Kirigami.Units.smallSpacing

                                QQC2.Button {
                                    text: (rightPanel.selectedItem && rightPanel.selectedItem.isConnected) ? i18n("Disconnect") : i18n("Connect")
                                    icon.name: (rightPanel.selectedItem && rightPanel.selectedItem.isConnected) ? "network-disconnect" : "network-connect"
                                    onClicked: {
                                        if (!rightPanel.selectedItem || typeof kcm === "undefined") return;
                                        if (rightPanel.selectedItem.isConnected) {
                                            if (rightPanel.selectedItem.type === "wifi") kcm.disconnectWifi(rightPanel.selectedItem.name);
                                            else kcm.executeLinkAction("disconnect", rightPanel.selectedItem.name);
                                        } else {
                                            if (rightPanel.selectedItem.type === "wifi") {
                                                if (rightPanel.selectedItem.security && rightPanel.selectedItem.security !== "open" && rightPanel.selectedItem.security !== "none") {
                                                    pwdBox.visible = true;
                                                    wifiPwdInput.forceActiveFocus();
                                                } else {
                                                    kcm.connectWifi(rightPanel.selectedItem.name, "");
                                                }
                                            } else {
                                                kcm.executeLinkAction("connect", rightPanel.selectedItem.name);
                                            }
                                        }
                                    }
                                }

                                QQC2.Button {
                                    text: i18n("Reconfigure")
                                    icon.name: "view-refresh"
                                    visible: rightPanel.selectedItem && rightPanel.selectedItem.isConnected && rightPanel.selectedItem.type === "ethernet"
                                    onClicked: {
                                        if (typeof kcm !== "undefined" && rightPanel.selectedItem) {
                                            kcm.executeLinkAction("reconfigure", rightPanel.selectedItem.name);
                                        }
                                    }
                                }

                                QQC2.Button {
                                    text: i18n("Renew IP")
                                    icon.name: "network-connect"
                                    visible: rightPanel.selectedItem && rightPanel.selectedItem.isConnected && rightPanel.selectedItem.type === "ethernet"
                                    onClicked: {
                                        if (typeof kcm !== "undefined" && rightPanel.selectedItem) {
                                            kcm.executeLinkAction("renew", rightPanel.selectedItem.name);
                                        }
                                    }
                                }
                            }
                        }
                    }

                    // Inline Wi-Fi Password box if connecting
                    RowLayout {
                        id: pwdBox
                        Layout.fillWidth: true
                        Layout.leftMargin: Kirigami.Units.largeSpacing
                        Layout.rightMargin: Kirigami.Units.largeSpacing
                        visible: false
                        spacing: Kirigami.Units.smallSpacing

                        QQC2.TextField {
                            id: wifiPwdInput
                            Layout.fillWidth: true
                            placeholderText: i18n("Enter Wi-Fi Password…")
                            echoMode: showPwdCheck.checked ? TextInput.Normal : TextInput.Password
                            onAccepted: connectBtn.clicked()
                        }

                        QQC2.ToolButton {
                            id: showPwdCheck
                            checkable: true
                            icon.name: checked ? "visibility" : "hint"
                            QQC2.ToolTip.text: i18n("Show password")
                            QQC2.ToolTip.visible: hovered
                        }

                        QQC2.Button {
                            id: connectBtn
                            text: i18n("Connect")
                            icon.name: "network-connect"
                            enabled: wifiPwdInput.text.length >= 8 || (rightPanel.selectedItem && rightPanel.selectedItem.security === "open")
                            onClicked: {
                                if (typeof kcm !== "undefined" && rightPanel.selectedItem) {
                                    kcm.connectWifi(rightPanel.selectedItem.name, wifiPwdInput.text);
                                    wifiPwdInput.text = "";
                                    pwdBox.visible = false;
                                }
                            }
                        }

                        QQC2.Button {
                            text: i18n("Cancel")
                            onClicked: {
                                wifiPwdInput.text = "";
                                pwdBox.visible = false;
                            }
                        }
                    }

                    Kirigami.Separator {
                        Layout.fillWidth: true
                        Layout.leftMargin: Kirigami.Units.largeSpacing
                        Layout.rightMargin: Kirigami.Units.largeSpacing
                        visible: rightPanel.selectedItem !== null
                    }

                    // 2. Details using Kirigami.FormLayout
                    Kirigami.FormLayout {
                        Layout.fillWidth: true
                        Layout.leftMargin: Kirigami.Units.largeSpacing
                        Layout.rightMargin: Kirigami.Units.largeSpacing
                        visible: rightPanel.selectedItem !== null

                        QQC2.Label {
                            Kirigami.FormData.label: i18n("Interface:")
                            text: rightPanel.selectedItem ? rightPanel.selectedItem.name : ""
                            font.family: "monospace"
                        }

                        QQC2.Label {
                            Kirigami.FormData.label: i18n("Current Speed:")
                            text: rightPanel.selectedItem ? rightPanel.selectedItem.speed_text : ""
                            font.family: "monospace"
                            color: Kirigami.Theme.positiveTextColor
                            visible: rightPanel.selectedItem && rightPanel.selectedItem.isConnected
                        }

                        RowLayout {
                            Kirigami.FormData.label: i18n("IPv4 Address:")
                            visible: rightPanel.selectedItem && Boolean(rightPanel.selectedItem.ipv4_all)
                            spacing: Kirigami.Units.smallSpacing

                            QQC2.Label {
                                text: rightPanel.selectedItem ? rightPanel.selectedItem.ipv4_all : ""
                                font.family: "monospace"
                            }
                            QQC2.ToolButton {
                                icon.name: "edit-copy"
                                display: QQC2.AbstractButton.IconOnly
                                QQC2.ToolTip.text: i18n("Copy to clipboard")
                                QQC2.ToolTip.visible: hovered
                                onClicked: clipboard.content = rightPanel.selectedItem ? rightPanel.selectedItem.ip : ""
                            }
                        }

                        RowLayout {
                            Kirigami.FormData.label: i18n("Default Gateway:")
                            visible: rightPanel.selectedItem && Boolean(rightPanel.selectedItem.gateway)
                            spacing: Kirigami.Units.smallSpacing

                            QQC2.Label {
                                text: rightPanel.selectedItem ? rightPanel.selectedItem.gateway : ""
                                font.family: "monospace"
                            }
                            QQC2.ToolButton {
                                icon.name: "edit-copy"
                                display: QQC2.AbstractButton.IconOnly
                                QQC2.ToolTip.text: i18n("Copy to clipboard")
                                QQC2.ToolTip.visible: hovered
                                onClicked: clipboard.content = rightPanel.selectedItem ? rightPanel.selectedItem.gateway : ""
                            }
                        }

                        RowLayout {
                            Kirigami.FormData.label: i18n("DNS Servers:")
                            visible: rightPanel.selectedItem && Boolean(rightPanel.selectedItem.dns)
                            spacing: Kirigami.Units.smallSpacing

                            QQC2.Label {
                                text: rightPanel.selectedItem ? rightPanel.selectedItem.dns : ""
                                font.family: "monospace"
                            }
                            QQC2.ToolButton {
                                icon.name: "edit-copy"
                                display: QQC2.AbstractButton.IconOnly
                                QQC2.ToolTip.text: i18n("Copy to clipboard")
                                QQC2.ToolTip.visible: hovered
                                onClicked: clipboard.content = rightPanel.selectedItem ? rightPanel.selectedItem.dns : ""
                            }
                        }

                        RowLayout {
                            Kirigami.FormData.label: i18n("Hardware (MAC):")
                            visible: rightPanel.selectedItem && Boolean(rightPanel.selectedItem.mac)
                            spacing: Kirigami.Units.smallSpacing

                            QQC2.Label {
                                text: rightPanel.selectedItem ? rightPanel.selectedItem.mac : ""
                                font.family: "monospace"
                            }
                            QQC2.ToolButton {
                                icon.name: "edit-copy"
                                display: QQC2.AbstractButton.IconOnly
                                QQC2.ToolTip.text: i18n("Copy to clipboard")
                                QQC2.ToolTip.visible: hovered
                                onClicked: clipboard.content = rightPanel.selectedItem ? rightPanel.selectedItem.mac : ""
                            }
                        }

                        QQC2.Label {
                            Kirigami.FormData.label: i18n("MTU:")
                            text: rightPanel.selectedItem ? rightPanel.selectedItem.mtu.toString() : ""
                            font.family: "monospace"
                            visible: rightPanel.selectedItem && Boolean(rightPanel.selectedItem.mtu)
                        }

                        QQC2.Label {
                            Kirigami.FormData.label: i18n("Security:")
                            text: (rightPanel.selectedItem && rightPanel.selectedItem.security) ? rightPanel.selectedItem.security.toUpperCase() : i18n("Open")
                            visible: rightPanel.selectedItem && rightPanel.selectedItem.type === "wifi" && (!rightPanel.selectedItem.isConnected || Boolean(rightPanel.selectedItem.security))
                        }
                    }

                    // Placeholder when no item is selected
                    Kirigami.PlaceholderMessage {
                        Layout.fillWidth: true
                        Layout.fillHeight: true
                        visible: rightPanel.selectedItem === null
                        icon.name: "preferences-system-network"
                        text: i18n("Select a connection")
                        explanation: i18n("Select a network from the left to view and manage its details.")
                    }
                }
            }
        }
    }

    // ==========================================
    // PAGE 2: IKEv2/IPsec VPN (strongSwan)
    // ==========================================
    RowLayout {
        id: vpnPane
        anchors.fill: parent
        anchors.topMargin: pageTabs.height
        visible: pageTabs.currentIndex === 1
        spacing: Kirigami.Units.largeSpacing

        readonly property var profiles: (typeof kcm !== "undefined" && kcm.vpnProfiles) ? kcm.vpnProfiles : []
        readonly property var sas: (typeof kcm !== "undefined" && kcm.vpnSas) ? kcm.vpnSas : []
        readonly property var service: (typeof kcm !== "undefined" && kcm.vpnService) ? kcm.vpnService : ({})
        readonly property var personal: (typeof kcm !== "undefined" && kcm.personalCerts) ? kcm.personalCerts : []
        readonly property var authorities: (typeof kcm !== "undefined" && kcm.caCerts) ? kcm.caCerts : []
        readonly property var diagnostics: (typeof kcm !== "undefined" && kcm.vpnDiagnostics) ? kcm.vpnDiagnostics : []
        readonly property var summary: (typeof kcm !== "undefined" && kcm.vpnSummary) ? kcm.vpnSummary : ({})
        // vpn_status reports the full service block; before it arrives `status.vpn` answers.
        readonly property bool serviceKnown: service.installed !== undefined || summary.installed !== undefined
        readonly property bool serviceInstalled: (service.installed !== undefined) ? Boolean(service.installed) : Boolean(summary.installed)
        readonly property bool serviceActive: (service.active !== undefined) ? Boolean(service.active) : Boolean(summary.active)
        readonly property bool diagnosticsLoading: (typeof kcm !== "undefined" && kcm.vpnDiagnosticsLoading) ? kcm.vpnDiagnosticsLoading : false
        readonly property bool statusLoaded: (typeof kcm !== "undefined" && kcm.vpnStatusLoaded) ? kcm.vpnStatusLoaded : false
        readonly property bool certificatesLoaded: (typeof kcm !== "undefined" && kcm.certificatesLoaded) ? kcm.certificatesLoaded : false

        readonly property var selectedProfile: (profileList.currentIndex >= 0 && profileList.currentIndex < profiles.length)
            ? profiles[profileList.currentIndex]
            : null
        readonly property string selectedId: selectedProfile ? String(selectedProfile.id || "") : ""

        function saState(id) {
            if (!id) {
                return "";
            }
            for (let i = 0; i < sas.length; i++) {
                if (sas[i] && String(sas[i].id || "") === id) {
                    return String(sas[i].state || "");
                }
            }
            return "";
        }

        function saFor(id) {
            for (let i = 0; i < sas.length; i++) {
                if (sas[i] && String(sas[i].id || "") === id) {
                    return sas[i];
                }
            }
            return null;
        }

        function isEstablished(id) {
            return saState(id) === "ESTABLISHED";
        }

        function loadSelectedDiagnostics() {
            if (typeof kcm !== "undefined" && selectedId.length > 0) {
                kcm.loadVpnDiagnostics(selectedId);
            }
        }

        function certOptions(list) {
            const options = [{ label: i18n("Not selected"), value: "" }];
            for (let i = 0; i < list.length; i++) {
                const cert = list[i] || {};
                const subject = String(cert.subject || cert.file || cert.id || "");
                const label = cert.expired
                    ? i18n("%1 (expired)", subject)
                    : subject;
                options.push({ label: label, value: String(cert.id || "") });
            }
            return options;
        }

        function profileField(profile, key) {
            if (!profile) {
                return "";
            }
            const value = profile[key];
            return (value === undefined || value === null) ? "" : String(value);
        }

        function joinField(profile, key) {
            if (!profile || !profile[key] || !profile[key].length) {
                return "";
            }
            return profile[key].join(", ");
        }

        function levelColor(level) {
            switch (String(level || "")) {
            case "0":
            case "1":
            case "2":
            case "3":
                return Kirigami.Theme.negativeTextColor;
            case "4":
                return Kirigami.Theme.neutralTextColor;
            default:
                return Kirigami.Theme.textColor;
            }
        }

        // journalctl reports __REALTIME_TIMESTAMP in microseconds since the epoch.
        function formatEntryTime(ts) {
            const micros = Number(ts || 0);
            if (!isFinite(micros) || micros <= 0) {
                return "";
            }
            return new Date(micros / 1000).toLocaleString();
        }

        onProfilesChanged: {
            if (profileList.currentIndex >= profiles.length || profileList.currentIndex === -1) {
                profileList.currentIndex = profiles.length > 0 ? 0 : -1;
            }
        }

        onSelectedIdChanged: {
            if (typeof kcm !== "undefined") {
                if (selectedId.length > 0) {
                    kcm.loadVpnDiagnostics(selectedId);
                } else {
                    kcm.loadVpnDiagnostics("");
                }
            }
        }

        // ---------- LEFT PANE: profile list ----------
        Item {
            Layout.fillHeight: true
            Layout.preferredWidth: Kirigami.Units.gridUnit * 15
            Layout.minimumWidth: Kirigami.Units.gridUnit * 13

            ColumnLayout {
                anchors.fill: parent
                spacing: Kirigami.Units.smallSpacing

                Kirigami.InlineMessage {
                    Layout.fillWidth: true
                    visible: vpnPane.serviceKnown && !vpnPane.serviceInstalled
                    type: Kirigami.MessageType.Warning
                    text: i18n("strongSwan is not installed. Install the strongswan package to use VPN profiles.")
                }

                Kirigami.InlineMessage {
                    Layout.fillWidth: true
                    visible: vpnPane.serviceKnown && vpnPane.serviceInstalled && !vpnPane.serviceActive
                    type: Kirigami.MessageType.Information
                    text: i18n("The strongSwan service is not running. Enable it with: systemctl enable --now strongswan.service")
                }

                QQC2.ScrollView {
                    Layout.fillWidth: true
                    Layout.fillHeight: true
                    Kirigami.StyleHints.showFramedBackground: true

                    ListView {
                        id: profileList
                        clip: true
                        boundsBehavior: Flickable.StopAtBounds
                        model: vpnPane.profiles
                        currentIndex: -1

                        delegate: QQC2.ItemDelegate {
                            width: profileList.width
                            highlighted: profileList.currentIndex === index
                            onClicked: profileList.currentIndex = index

                            contentItem: RowLayout {
                                spacing: Kirigami.Units.smallSpacing

                                Kirigami.Icon {
                                    source: "network-vpn"
                                    color: vpnPane.isEstablished(String(modelData.id || ""))
                                        ? Kirigami.Theme.positiveTextColor
                                        : Kirigami.Theme.disabledTextColor
                                    Layout.preferredWidth: Kirigami.Units.iconSizes.medium
                                    Layout.preferredHeight: Kirigami.Units.iconSizes.medium
                                }

                                ColumnLayout {
                                    Layout.fillWidth: true
                                    spacing: 1

                                    QQC2.Label {
                                        Layout.fillWidth: true
                                        elide: Text.ElideRight
                                        font.weight: vpnPane.isEstablished(String(modelData.id || "")) ? Font.DemiBold : Font.Normal
                                        text: String(modelData.name || modelData.id || "")
                                    }

                                    QQC2.Label {
                                        Layout.fillWidth: true
                                        elide: Text.ElideRight
                                        font: Kirigami.Theme.smallFont
                                        text: {
                                            const state = vpnPane.saState(String(modelData.id || ""));
                                            if (state === "ESTABLISHED") {
                                                return i18n("Connected");
                                            }
                                            return state.length > 0 ? state : i18n("Not connected");
                                        }
                                        color: vpnPane.isEstablished(String(modelData.id || ""))
                                            ? Kirigami.Theme.positiveTextColor
                                            : Kirigami.Theme.disabledTextColor
                                    }
                                }
                            }
                        }

                        Kirigami.PlaceholderMessage {
                            anchors.centerIn: parent
                            width: parent.width - (Kirigami.Units.largeSpacing * 2)
                            visible: profileList.count === 0
                            icon.name: "network-vpn"
                            text: {
                                if (vpnPane.statusLoaded) {
                                    return i18n("No VPN profiles");
                                }
                                return typeof kcm !== "undefined" && kcm.vpnError.length > 0
                                    ? i18n("Profiles could not be read")
                                    : i18n("Loading VPN profiles…");
                            }
                            explanation: {
                                if (vpnPane.statusLoaded) {
                                    return i18n("Create an IKEv2/IPsec profile to connect to a VPN gateway.");
                                }
                                return typeof kcm !== "undefined" && kcm.vpnError.length > 0
                                    ? i18n("Reading profiles needs authorization for the privileged helper.")
                                    : i18n("Reading profiles from the privileged helper requires authorization.");
                            }
                        }
                    }
                }

                RowLayout {
                    Layout.fillWidth: true
                    spacing: Kirigami.Units.smallSpacing

                    QQC2.Button {
                        text: i18n("New Profile")
                        icon.name: "list-add"
                        onClicked: profileEditor.openForProfile(null)
                    }

                    QQC2.ToolButton {
                        icon.name: "view-refresh"
                        display: QQC2.AbstractButton.IconOnly
                        QQC2.ToolTip.text: i18n("Refresh VPN state")
                        QQC2.ToolTip.visible: hovered
                        onClicked: {
                            if (typeof kcm !== "undefined") {
                                kcm.refreshVpn();
                            }
                        }
                    }

                    Item { Layout.fillWidth: true }
                }
            }
        }

        // ---------- RIGHT PANE: selected profile ----------
        Item {
            Layout.fillWidth: true
            Layout.fillHeight: true

            QQC2.ScrollView {
                anchors.fill: parent
                contentWidth: availableWidth
                clip: true

                ColumnLayout {
                    width: parent.width
                    spacing: Kirigami.Units.largeSpacing

                    RowLayout {
                        Layout.fillWidth: true
                        Layout.leftMargin: Kirigami.Units.largeSpacing
                        Layout.rightMargin: Kirigami.Units.largeSpacing
                        Layout.topMargin: Kirigami.Units.largeSpacing
                        spacing: Kirigami.Units.smallSpacing
                        visible: typeof kcm !== "undefined" && Boolean(kcm.vpnError) && kcm.vpnError.length > 0

                        Kirigami.InlineMessage {
                            Layout.fillWidth: true
                            type: Kirigami.MessageType.Error
                            text: (typeof kcm !== "undefined" && kcm.vpnErrorDetail) ? kcm.vpnErrorDetail : ""
                        }

                        QQC2.ToolButton {
                            icon.name: "dialog-close"
                            display: QQC2.AbstractButton.IconOnly
                            QQC2.ToolTip.text: i18n("Dismiss")
                            QQC2.ToolTip.visible: hovered
                            onClicked: if (typeof kcm !== "undefined") kcm.clearVpnError()
                        }
                    }

                    // Header and actions
                    RowLayout {
                        Layout.fillWidth: true
                        Layout.leftMargin: Kirigami.Units.largeSpacing
                        Layout.rightMargin: Kirigami.Units.largeSpacing
                        Layout.topMargin: Kirigami.Units.largeSpacing
                        spacing: Kirigami.Units.largeSpacing
                        visible: vpnPane.selectedProfile !== null

                        Kirigami.Icon {
                            Layout.alignment: Qt.AlignVCenter
                            Layout.preferredWidth: Kirigami.Units.iconSizes.huge
                            Layout.preferredHeight: Kirigami.Units.iconSizes.huge
                            source: "network-vpn"
                            color: vpnPane.isEstablished(vpnPane.selectedId)
                                ? Kirigami.Theme.positiveTextColor
                                : Kirigami.Theme.disabledTextColor
                        }

                        ColumnLayout {
                            Layout.fillWidth: true
                            spacing: Kirigami.Units.smallSpacing

                            QQC2.Label {
                                Layout.fillWidth: true
                                elide: Text.ElideRight
                                font.pointSize: Kirigami.Theme.defaultFont.pointSize * 1.3
                                font.weight: Font.Bold
                                text: vpnPane.selectedProfile
                                    ? String(vpnPane.selectedProfile.name || vpnPane.selectedProfile.id || "")
                                    : ""
                            }

                            QQC2.Label {
                                Layout.fillWidth: true
                                font.pointSize: Kirigami.Theme.smallFont.pointSize
                                color: vpnPane.isEstablished(vpnPane.selectedId)
                                    ? Kirigami.Theme.positiveTextColor
                                    : Kirigami.Theme.disabledTextColor
                                text: {
                                    if (vpnPane.selectedProfile === null) {
                                        return "";
                                    }
                                    const state = vpnPane.saState(vpnPane.selectedId);
                                    if (state === "ESTABLISHED") {
                                        const sa = vpnPane.saFor(vpnPane.selectedId);
                                        const local = sa ? String(sa.local_ip || "") : "";
                                        const remote = sa ? String(sa.remote_ip || "") : "";
                                        return (local.length > 0 || remote.length > 0)
                                            ? i18n("Connected • local %1, remote %2", local, remote)
                                            : i18n("Connected");
                                    }
                                    if (state.length > 0) {
                                        return state;
                                    }
                                    if (vpnPane.serviceKnown && !vpnPane.serviceInstalled) {
                                        return i18n("strongSwan is not installed");
                                    }
                                    if (vpnPane.serviceKnown && !vpnPane.serviceActive) {
                                        return i18n("strongSwan service is inactive");
                                    }
                                    return i18n("Not connected");
                                }
                            }

                            Flow {
                                Layout.fillWidth: true
                                spacing: Kirigami.Units.smallSpacing

                                QQC2.Button {
                                    icon.name: "network-connect"
                                    text: i18n("Connect")
                                    enabled: typeof kcm !== "undefined" && !kcm.vpnBusy && !vpnPane.isEstablished(vpnPane.selectedId)
                                    onClicked: {
                                        if (typeof kcm !== "undefined") {
                                            kcm.connectVpn(vpnPane.selectedId);
                                        }
                                    }
                                }

                                QQC2.Button {
                                    icon.name: "network-disconnect"
                                    text: i18n("Disconnect")
                                    enabled: typeof kcm !== "undefined" && !kcm.vpnBusy && vpnPane.isEstablished(vpnPane.selectedId)
                                    onClicked: {
                                        if (typeof kcm !== "undefined") {
                                            kcm.disconnectVpn(vpnPane.selectedId);
                                        }
                                    }
                                }

                                QQC2.Button {
                                    icon.name: "document-edit"
                                    text: i18n("Edit")
                                    enabled: typeof kcm !== "undefined" && !kcm.vpnBusy
                                    onClicked: profileEditor.openForProfile(vpnPane.selectedProfile)
                                }

                                QQC2.Button {
                                    icon.name: "edit-delete"
                                    text: i18n("Delete")
                                    enabled: typeof kcm !== "undefined" && !kcm.vpnBusy
                                    onClicked: deleteDialog.openForProfile(vpnPane.selectedProfile)
                                }
                            }
                        }
                    }

                    Kirigami.Separator {
                        Layout.fillWidth: true
                        Layout.leftMargin: Kirigami.Units.largeSpacing
                        Layout.rightMargin: Kirigami.Units.largeSpacing
                        visible: vpnPane.selectedProfile !== null
                    }

                    Kirigami.FormLayout {
                        Layout.fillWidth: true
                        Layout.leftMargin: Kirigami.Units.largeSpacing
                        Layout.rightMargin: Kirigami.Units.largeSpacing
                        visible: vpnPane.selectedProfile !== null

                        QQC2.Label {
                            Kirigami.FormData.label: i18n("Gateway:")
                            font.family: "monospace"
                            visible: text.length > 0
                            text: vpnPane.profileField(vpnPane.selectedProfile, "gateway")
                        }

                        QQC2.Label {
                            Kirigami.FormData.label: i18n("Server identity:")
                            font.family: "monospace"
                            visible: text.length > 0
                            text: vpnPane.profileField(vpnPane.selectedProfile, "server_id")
                        }

                        QQC2.Label {
                            Kirigami.FormData.label: i18n("Local identity:")
                            font.family: "monospace"
                            visible: text.length > 0
                            text: vpnPane.profileField(vpnPane.selectedProfile, "local_id")
                        }

                        QQC2.Label {
                            Kirigami.FormData.label: i18n("Authentication:")
                            visible: text.length > 0
                            text: {
                                const auth = vpnPane.profileField(vpnPane.selectedProfile, "auth");
                                if (auth === "eap-tls") {
                                    return i18n("EAP-TLS");
                                }
                                return auth === "cert" ? i18n("Client certificate") : auth;
                            }
                        }

                        QQC2.Label {
                            Kirigami.FormData.label: i18n("Tunnel:")
                            visible: text.length > 0
                            text: {
                                const mode = vpnPane.profileField(vpnPane.selectedProfile, "mode");
                                if (mode === "full") {
                                    return i18n("Full tunnel");
                                }
                                if (mode === "split") {
                                    const subnets = vpnPane.joinField(vpnPane.selectedProfile, "remote_ts");
                                    return subnets.length > 0 ? i18n("Split tunnel • %1", subnets) : i18n("Split tunnel");
                                }
                                return mode;
                            }
                        }

                        QQC2.Label {
                            Kirigami.FormData.label: i18n("IKE proposal:")
                            font.family: "monospace"
                            visible: text.length > 0
                            text: vpnPane.profileField(vpnPane.selectedProfile, "proposals_ike")
                        }

                        QQC2.Label {
                            Kirigami.FormData.label: i18n("ESP proposal:")
                            font.family: "monospace"
                            visible: text.length > 0
                            text: vpnPane.profileField(vpnPane.selectedProfile, "proposals_esp")
                        }

                        QQC2.Label {
                            Kirigami.FormData.label: i18n("DNS servers:")
                            font.family: "monospace"
                            visible: text.length > 0
                            text: vpnPane.joinField(vpnPane.selectedProfile, "dns")
                        }

                        QQC2.Label {
                            Kirigami.FormData.label: i18n("Dead peer detection:")
                            font.family: "monospace"
                            visible: text.length > 0
                            text: vpnPane.profileField(vpnPane.selectedProfile, "dpd_delay")
                        }

                        QQC2.Label {
                            Kirigami.FormData.label: i18n("Always On:")
                            text: Boolean(vpnPane.selectedProfile && vpnPane.selectedProfile.always_on) ? i18n("Enabled") : i18n("Disabled")
                        }

                        QQC2.Label {
                            Layout.fillWidth: true
                            visible: vpnPane.profileField(vpnPane.selectedProfile, "gateway").length === 0
                            wrapMode: Text.WordWrap
                            color: Kirigami.Theme.disabledTextColor
                            text: i18n("The backend reported only the name of this profile. Open Edit to review and complete its settings.")
                        }
                    }

                    Kirigami.Separator {
                        Layout.fillWidth: true
                        Layout.leftMargin: Kirigami.Units.largeSpacing
                        Layout.rightMargin: Kirigami.Units.largeSpacing
                        visible: vpnPane.selectedProfile !== null
                    }

                    // Diagnostics for the selected profile
                    ColumnLayout {
                        Layout.fillWidth: true
                        Layout.leftMargin: Kirigami.Units.largeSpacing
                        Layout.rightMargin: Kirigami.Units.largeSpacing
                        Layout.bottomMargin: Kirigami.Units.largeSpacing
                        spacing: Kirigami.Units.smallSpacing
                        visible: vpnPane.selectedProfile !== null

                        RowLayout {
                            Layout.fillWidth: true

                            QQC2.Label {
                                Layout.fillWidth: true
                                text: i18n("strongSwan log")
                                font.weight: Font.DemiBold
                            }

                            QQC2.ToolButton {
                                icon.name: "view-refresh"
                                display: QQC2.AbstractButton.IconOnly
                                QQC2.ToolTip.text: i18n("Reload log entries")
                                QQC2.ToolTip.visible: hovered
                                onClicked: vpnPane.loadSelectedDiagnostics()
                            }
                        }

                        QQC2.Label {
                            Layout.fillWidth: true
                            visible: vpnPane.diagnostics.length === 0 || vpnPane.diagnosticsLoading
                            wrapMode: Text.WordWrap
                            color: Kirigami.Theme.disabledTextColor
                            text: vpnPane.diagnosticsLoading
                                ? i18n("Loading log entries…")
                                : i18n("No log entries were reported for this profile.")
                        }

                        Repeater {
                            model: vpnPane.diagnostics

                            delegate: RowLayout {
                                Layout.fillWidth: true
                                spacing: Kirigami.Units.smallSpacing

                                QQC2.Label {
                                    Layout.alignment: Qt.AlignTop
                                    font.family: "monospace"
                                    color: Kirigami.Theme.disabledTextColor
                                    text: vpnPane.formatEntryTime(modelData.ts)
                                }

                                QQC2.Label {
                                    Layout.alignment: Qt.AlignTop
                                    font.family: "monospace"
                                    color: vpnPane.levelColor(modelData.level)
                                    text: String(modelData.level || "")
                                }

                                QQC2.Label {
                                    Layout.fillWidth: true
                                    wrapMode: Text.WrapAnywhere
                                    text: String(modelData.message || "")
                                }
                            }
                        }
                    }

                    Kirigami.PlaceholderMessage {
                        Layout.fillWidth: true
                        Layout.fillHeight: true
                        visible: vpnPane.selectedProfile === null
                        icon.name: "network-vpn"
                        text: i18n("Select a VPN profile")
                        explanation: i18n("Select a profile on the left to connect to it, edit it or read its log.")
                    }
                }
            }
        }
    }

    Kirigami.Dialog {
        id: deleteDialog

        property var target: null

        title: i18n("Delete VPN profile")

        standardButtons: Kirigami.Dialog.Ok | Kirigami.Dialog.Cancel

        function openForProfile(profile) {
            target = profile;
            open();
        }

        onAccepted: {
            if (target && typeof kcm !== "undefined") {
                kcm.deleteVpnProfile(String(target.id || ""));
            }
        }

        QQC2.Label {
            text: deleteDialog.target
                ? i18n("The profile “%1” and its stored secret will be removed.", String(deleteDialog.target.name || deleteDialog.target.id || ""))
                : ""
            wrapMode: Text.WordWrap
        }
    }

    Kirigami.Dialog {
        id: profileEditor

        property string profileId: ""
        property bool isNewProfile: true
        property bool settingsReported: true
        property string eapSecret: ""

        readonly property bool missingName: nameField.text.trim().length === 0
        readonly property bool missingGateway: gatewayField.text.trim().length === 0
        readonly property bool missingServerId: serverIdField.text.trim().length === 0
        readonly property bool missingCa: caPicker.currentValue.length === 0
        readonly property bool missingCert: certPicker.currentValue.length === 0
        readonly property bool missingSubnets: modePicker.currentValue === "split" && remoteTsField.text.trim().length === 0
        readonly property bool canSave: !missingName && !missingGateway && !missingServerId && !missingCa
            && !missingCert && !missingSubnets

        title: isNewProfile ? i18n("New VPN profile") : i18n("Edit VPN profile")
        padding: Kirigami.Units.largeSpacing
        preferredWidth: Kirigami.Units.gridUnit * 30
        standardButtons: Kirigami.Dialog.NoButton

        function subnetsToList(text) {
            return text.split(/[\s,]+/).filter(function (item) {
                return item.length > 0;
            });
        }

        function openForProfile(profile) {
            if (profile) {
                profileId = String(profile.id || "");
                isNewProfile = false;
                // vpn_status only publishes identifiers, so a stored profile may arrive bare.
                settingsReported = profile.gateway !== undefined;
                nameField.text = String(profile.name || "");
                gatewayField.text = String(profile.gateway || "");
                serverIdField.text = String(profile.server_id || "");
                localIdField.text = String(profile.local_id || "");
                authPicker.currentValue = String(profile.auth || "cert");
                certPicker.currentValue = String(profile.cert_id || "");
                caPicker.currentValue = String(profile.ca_id || "");
                ikeField.text = String(profile.proposals_ike || "");
                espField.text = String(profile.proposals_esp || "");
                modePicker.currentValue = String(profile.mode || "full");
                remoteTsField.text = (profile.remote_ts && profile.remote_ts.length) ? profile.remote_ts.join(", ") : "";
                dnsField.text = (profile.dns && profile.dns.length) ? profile.dns.join(", ") : "";
                dpdField.text = String(profile.dpd_delay || "");
                alwaysOnCheck.checked = Boolean(profile.always_on);
            } else {
                profileId = "";
                isNewProfile = true;
                settingsReported = true;
                nameField.text = "";
                gatewayField.text = "";
                serverIdField.text = "";
                localIdField.text = "";
                authPicker.currentValue = "cert";
                certPicker.currentValue = "";
                caPicker.currentValue = "";
                ikeField.text = "aes256-sha256-modp2048";
                espField.text = "aes256-sha256";
                modePicker.currentValue = "full";
                remoteTsField.text = "";
                dnsField.text = "";
                dpdField.text = "30s";
                alwaysOnCheck.checked = false;
            }
            eapSecret = "";
            secretField.text = "";
            if (typeof kcm !== "undefined") {
                kcm.clearVpnError();
                kcm.refreshCertificates();
            }
            open();
        }

        function save() {
            if (!canSave || typeof kcm === "undefined") {
                return;
            }
            const body = {
                "id": profileId,
                "name": nameField.text.trim(),
                "gateway": gatewayField.text.trim(),
                "server_id": serverIdField.text.trim(),
                "local_id": localIdField.text.trim(),
                "auth": authPicker.currentValue,
                "cert_id": certPicker.currentValue,
                "ca_id": caPicker.currentValue,
                "proposals_ike": ikeField.text.trim(),
                "proposals_esp": espField.text.trim(),
                "mode": modePicker.currentValue,
                "remote_ts": modePicker.currentValue === "split" ? subnetsToList(remoteTsField.text) : [],
                "dns": subnetsToList(dnsField.text),
                "dpd_delay": dpdField.text.trim(),
                "always_on": alwaysOnCheck.checked
            };
            kcm.saveVpnProfile(body, authPicker.currentValue === "eap-tls" ? eapSecret : "");
        }

        onClosed: {
            profileId = "";
            secretField.text = "";
            eapSecret = "";
            if (typeof kcm !== "undefined") {
                kcm.clearVpnError();
            }
        }

        ColumnLayout {
            spacing: Kirigami.Units.smallSpacing

            Kirigami.InlineMessage {
                Layout.fillWidth: true
                type: Kirigami.MessageType.Error
                visible: typeof kcm !== "undefined" && Boolean(kcm.vpnError) && kcm.vpnError.length > 0
                text: (typeof kcm !== "undefined" && kcm.vpnErrorDetail) ? kcm.vpnErrorDetail : ""
            }

            Kirigami.InlineMessage {
                Layout.fillWidth: true
                type: Kirigami.MessageType.Warning
                visible: vpnPane.certificatesLoaded && vpnPane.personal.length === 0
                text: i18n("No personal certificates are available yet. Import a certificate before creating a client-certificate profile.")
            }

            Kirigami.InlineMessage {
                Layout.fillWidth: true
                type: Kirigami.MessageType.Warning
                visible: vpnPane.certificatesLoaded && vpnPane.authorities.length === 0
                text: i18n("No certificate authority is available yet. Import the CA certificate of the VPN gateway first.")
            }

            Kirigami.InlineMessage {
                Layout.fillWidth: true
                type: Kirigami.MessageType.Warning
                visible: !profileEditor.settingsReported
                text: i18n("The backend lists this profile by name only, so its stored settings are not shown. Fill in every field; saving replaces the stored profile.")
            }

            Kirigami.InlineMessage {
                Layout.fillWidth: true
                type: Kirigami.MessageType.Information
                visible: !profileEditor.canSave
                text: {
                    const reasons = [];
                    if (profileEditor.missingName) {
                        reasons.push(i18n("a profile name"));
                    }
                    if (profileEditor.missingGateway) {
                        reasons.push(i18n("a gateway address"));
                    }
                    if (profileEditor.missingServerId) {
                        reasons.push(i18n("a server identity"));
                    }
                    if (profileEditor.missingCa) {
                        reasons.push(i18n("a certificate authority"));
                    }
                    if (profileEditor.missingCert) {
                        reasons.push(i18n("a client certificate"));
                    }
                    if (profileEditor.missingSubnets) {
                        reasons.push(i18n("at least one subnet for a split tunnel"));
                    }
                    return i18n("Saving needs %1. The backend refuses a profile without a server identity and a CA, because neither the gateway nor its certificate could then be verified.", reasons.join(", "));
                }
            }

            Kirigami.FormLayout {
                Layout.fillWidth: true

                QQC2.TextField {
                    id: nameField
                    Kirigami.FormData.label: i18n("Name:")
                    Layout.fillWidth: true
                    placeholderText: i18n("Corporate VPN")
                }

                QQC2.TextField {
                    id: gatewayField
                    Kirigami.FormData.label: i18n("Gateway:")
                    Layout.fillWidth: true
                    placeholderText: i18n("vpn.example.com")
                }

                QQC2.TextField {
                    id: serverIdField
                    Kirigami.FormData.label: i18n("Server identity:")
                    Layout.fillWidth: true
                    placeholderText: i18n("vpn.example.com")
                }

                QQC2.TextField {
                    id: localIdField
                    Kirigami.FormData.label: i18n("Local identity:")
                    Layout.fillWidth: true
                    placeholderText: i18n("user@example.com")
                }

                ListPicker {
                    id: authPicker
                    Kirigami.FormData.label: i18n("Authentication:")
                    options: [
                        { label: i18n("Client certificate"), value: "cert" },
                        { label: i18n("EAP-TLS"), value: "eap-tls" }
                    ]
                    currentValue: "cert"
                }

                ListPicker {
                    id: certPicker
                    Kirigami.FormData.label: i18n("Certificate:")
                    options: vpnPane.certOptions(vpnPane.personal)
                    currentValue: ""
                    allowReload: true
                    onOpenRequested: if (typeof kcm !== "undefined") kcm.refreshCertificates()
                }

                ListPicker {
                    id: caPicker
                    Kirigami.FormData.label: i18n("Certificate authority:")
                    options: vpnPane.certOptions(vpnPane.authorities)
                    currentValue: ""
                    allowReload: true
                    onOpenRequested: if (typeof kcm !== "undefined") kcm.refreshCertificates()
                }

                QQC2.TextField {
                    id: secretField
                    Kirigami.FormData.label: i18n("EAP secret:")
                    Layout.fillWidth: true
                    visible: authPicker.currentValue === "eap-tls"
                    echoMode: TextInput.Password
                    placeholderText: i18n("Leave empty to keep the stored secret")
                    onTextChanged: profileEditor.eapSecret = text
                }

                QQC2.TextField {
                    id: ikeField
                    Kirigami.FormData.label: i18n("IKE proposal:")
                    Layout.fillWidth: true
                    placeholderText: i18n("aes256-sha256-modp2048")
                }

                QQC2.TextField {
                    id: espField
                    Kirigami.FormData.label: i18n("ESP proposal:")
                    Layout.fillWidth: true
                    placeholderText: i18n("aes256-sha256")
                }

                ListPicker {
                    id: modePicker
                    Kirigami.FormData.label: i18n("Tunnel mode:")
                    options: [
                        { label: i18n("Full tunnel (all traffic)"), value: "full" },
                        { label: i18n("Split tunnel (listed subnets only)"), value: "split" }
                    ]
                    currentValue: "full"
                }

                QQC2.TextField {
                    id: remoteTsField
                    Kirigami.FormData.label: i18n("Remote subnets:")
                    Layout.fillWidth: true
                    visible: modePicker.currentValue === "split"
                    placeholderText: i18n("10.0.0.0/8, 192.168.1.0/24")
                }

                QQC2.TextField {
                    id: dnsField
                    Kirigami.FormData.label: i18n("DNS servers:")
                    Layout.fillWidth: true
                    placeholderText: i18n("10.10.0.1")
                }

                QQC2.TextField {
                    id: dpdField
                    Kirigami.FormData.label: i18n("Dead peer detection:")
                    Layout.fillWidth: true
                    placeholderText: i18n("30s")
                }

                QQC2.CheckBox {
                    id: alwaysOnCheck
                    Kirigami.FormData.label: i18n("Always On:")
                    text: i18n("Reconnect automatically")
                }
            }
        }

        customFooterActions: [
            Kirigami.Action {
                text: profileEditor.isNewProfile ? i18n("Create") : i18n("Save")
                icon.name: "dialog-ok-apply"
                enabled: profileEditor.canSave && typeof kcm !== "undefined" && !kcm.vpnBusy
                onTriggered: profileEditor.save()
            },
            Kirigami.Action {
                text: i18n("Cancel")
                icon.name: "dialog-cancel"
                onTriggered: profileEditor.close()
            }
        ]
    }

    component ListPicker: RowLayout {
        id: picker

        property var options: []
        property string currentValue: ""
        property bool allowReload: false
        signal openRequested()

        Layout.fillWidth: true
        spacing: Kirigami.Units.smallSpacing

        function currentIndex() {
            for (let i = 0; i < options.length; i++) {
                if (String(options[i].value) === currentValue) {
                    return i;
                }
            }
            return 0;
        }

        QQC2.ComboBox {
            id: combo
            Layout.fillWidth: true
            model: picker.options.map(function (item) {
                return String(item.label);
            })
            onActivated: {
                const item = picker.options[index];
                picker.currentValue = item ? String(item.value) : "";
            }
            onPressedChanged: if (pressed) picker.openRequested()
        }

        function syncIndex() {
            combo.currentIndex = currentIndex();
        }

        onCurrentValueChanged: syncIndex()
        onOptionsChanged: syncIndex()
        Component.onCompleted: syncIndex()

        QQC2.ToolButton {
            visible: picker.allowReload
            icon.name: "view-refresh"
            display: QQC2.AbstractButton.IconOnly
            QQC2.ToolTip.text: i18n("Reload certificates")
            QQC2.ToolTip.visible: hovered
            onClicked: picker.openRequested()
        }
    }
}
