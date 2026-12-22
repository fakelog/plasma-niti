import QtQuick
import org.niti.qml 1.0
import QtQuick.Layouts
import QtQuick.Controls as QQC2
import QtQuick.Dialogs as Dialogs
import org.kde.kirigami as Kirigami
import org.kde.coreaddons as KCoreAddons
import org.kde.kquickcontrolsaddons as KQuickControlsAddons
import "../../package/contents/ui" as Presentation

Kirigami.Page {
    id: root

    title: i18n("Network & VPN")
    Kirigami.Theme.colorSet: Kirigami.Theme.Window

    implicitWidth: Kirigami.Units.gridUnit * 48
    implicitHeight: Kirigami.Units.gridUnit * 32

    KQuickControlsAddons.Clipboard {
        id: clipboard
    }

    NitiClient {
        id: client
    }
    readonly property var backendData: client.backendData
    readonly property var links: network.links
    readonly property var wifi: network.wifi
    readonly property var wifiRows: network.availableWifiRows.concat(network.disconnectedWifiRows)
    property bool modelReady: false
    property string section: "overview"
    property string selectedNetworkKey: ""
    readonly property var currentLink: network.activeLink
    readonly property bool compact: width < Kirigami.Units.gridUnit * 28

    function showNetworks() {
        section = "networks";
        searchField.clear();
        searchField.forceActiveFocus();
        client.refreshStatus();
        if (wifi.available && !client.isScanning) client.scanWifi();
    }

    function showOverview() {
        section = "overview";
        currentConnection.forceActiveFocus();
    }

    function showConnection(key) {
        searchField.clear();
        selectedNetworkKey = key;
        updateConnectionsModel();
        connectionScroll.contentItem.contentY = 0;
        section = "connection";
        backButton.forceActiveFocus();
    }

    function showVpn(id) {
        vpnPane.requestedProfileId = id;
        vpnScroll.contentItem.contentY = 0;
        section = "vpn";
        backButton.forceActiveFocus();
        client.refreshVpn();
    }

    function rate(speed) {
        return typeof speed === "number" && speed >= 0
            ? i18nc("Transfer rate per second", "%1/s", KCoreAddons.Format.formatByteSize(speed))
            : "—";
    }

    Presentation.NetworkPresentation {
        id: network
        snapshot: root.backendData
        scanResults: client.wifiNetworks
        disconnectedText: i18n("Disconnected")
        connectingText: i18n("Connecting")
        availableText: i18n("Available")
        hiddenNetworkText: i18n("Hidden Network")
    }

    Presentation.VpnProfileJob { id: vpnPresentation }

    function linkHasCarrier(link) {
        return !link || link.carrier === undefined || Boolean(link.carrier);
    }

    // Top notification message
    header: Kirigami.InlineMessage {
        id: importFeedback
        position: Kirigami.InlineMessage.Header
        visible: (client.bannerMessage && client.bannerMessage.length > 0) || false
        text: client.bannerMessage
        type: (client.bannerIsError) ? Kirigami.MessageType.Error : Kirigami.MessageType.Positive
        actions: Kirigami.Action {
            text: i18n("Dismiss")
            icon.name: "dialog-close"
            onTriggered: client.clearBanner()
        }
    }

    ListModel {
        id: connectionsModel
    }

    function updateConnectionsModel() {
        if (!modelReady) return;
        const search = searchField.text.toLowerCase().trim();
        const targetList = [];

        // 1. Connected Networks
        for (let i = 0; i < root.links.length; i++) {
            const l = root.links[i];
            if (l.type === "bridge" || l.name === "lo") continue;
            // Only the provider snapshot can confirm the link is connected.
            const isConn = network.isConnected(l);
            if (isConn) {
                const wifiDetails = l.type === "wlan" ? network.wifiDetails(l) : {};
                const title = l.type === "ether" ? i18n("Wired connection") : wifiDetails.ssid || l.name;
                if (search && !title.toLowerCase().includes(search) && !l.name.toLowerCase().includes(search)) continue;
                if (wifiDetails.ssid && selectedNetworkKey === "wifi_" + JSON.stringify([l.name, wifiDetails.ssid]))
                    selectedNetworkKey = "conn_" + l.name;

                const ipv4 = l.ipv4 || [];
                const speedStr = i18nc("Download and upload rates", "↓ %1, ↑ %2",
                    root.rate(l.rx_speed), root.rate(l.tx_speed));

                targetList.push({
                    key: "conn_" + l.name,
                    provider: l.provider_id || "",
                    binding: l.binding || "",
                    section: i18n("Connected"),
                    type: l.type === "wlan" ? "wifi" : "ethernet",
                    scanSsid: "",
                    iface: l.name,
                    name: l.name,
                    title: title,
                    subtitle: (ipv4.length > 0 ? ipv4[0] + " • " : "") + speedStr,
                    icon: network.linkIcon(l),
                    isConnected: true,
                    canRenew: network.canRenew(l),
                    ip: ipv4[0] || "",
                    ipv4_all: ipv4.join(", "),
                    gateway: l.gateway || "",
                    dns: (l.dns && l.dns.join(", ")) || "",
                    mac: l.mac || "",
                    mtu: l.mtu || 0,
                    speed_text: speedStr,
                    security: wifiDetails.security || "",
                    signal: wifiDetails.signal ?? 0,
                    statusText: l.state || i18n("Connected")
                });
            }
        }

        for (const row of wifiRows) {
            if (search && !row.title.toLowerCase().includes(search)) continue;
            const security = row.security && row.security !== "open" && row.security !== "none"
                ? row.security.toUpperCase() : i18n("Open");
            targetList.push(Object.assign({}, row, {
                section: row.scanSsid ? i18n("Available") : i18n("Other Connections"),
                provider: "",
                subtitle: row.scanSsid ? security + " • %" + row.signal : row.statusText,
                canRenew: false,
                ipv4_all: "",
                dns: "",
                speed_text: ""
            }));
        }

        // 3. Disconnected / Other Interfaces
        for (let k = 0; k < root.links.length; k++) {
            const l = root.links[k];
            if (l.type === "bridge" || l.name === "lo" || l.type === "wlan") continue;
            const isConn = network.isConnected(l);
            if (!isConn) {
                const title = (l.type === "ether" ? i18n("Wired connection") : l.name);
                if (search && !title.toLowerCase().includes(search)) continue;

                targetList.push({
                    key: "conn_" + l.name,
                    provider: l.provider_id || "",
                    binding: l.binding || "",
                    section: i18n("Other Connections"),
                    type: "ethernet",
                    scanSsid: "",
                    name: l.name,
                    title: title,
                    subtitle: linkHasCarrier(l) ? i18n("Disconnected") : i18n("Cable unplugged"),
                    icon: "network-wired",
                    isConnected: false,
                    canRenew: false,
                    ip: "",
                    ipv4_all: "",
                    gateway: "",
                    dns: "",
                    mac: l.mac || "",
                    mtu: l.mtu || 0,
                    speed_text: "",
                    security: "",
                    signal: 0,
                    statusText: linkHasCarrier(l) ? i18n("Disconnected") : i18n("Cable unplugged")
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
                if (existingIdx !== t) connectionsModel.move(existingIdx, t, 1);
            } else {
                if (t < connectionsModel.count) {
                    connectionsModel.insert(t, target);
                } else {
                    connectionsModel.append(target);
                }
            }
        }

        rightPanel.selectedItem = targetList.find(row => row.key === selectedNetworkKey) || null;
    }

    Connections {
        target: client

        function onVpnSaveFinished(ok, savedId) {
            if (!profileEditor.opened) {
                return;
            }
            if (!ok) {
                profileEditor.saveFailed = true;
                return;
            }
            profileEditor.eapSecret = "";
            profileEditor.close();
        }
    }

    onVisibleChanged: {
        if (modelReady) client.setMeterVisible(visible);
    }
    onBackendDataChanged: updateConnectionsModel()
    onWifiRowsChanged: updateConnectionsModel()

    Component.onCompleted: {
        modelReady = true;
        updateConnectionsModel();
        client.start();
        client.setMeterVisible(visible);
    }

    component OverviewRow: QQC2.ItemDelegate {
        id: row
        property string subtitle
        property string detail
        property bool connected: false
        Layout.fillWidth: true
        Accessible.name: [text, subtitle, detail].filter(Boolean).join(", ")
        padding: Kirigami.Units.largeSpacing
        contentItem: RowLayout {
            spacing: Kirigami.Units.largeSpacing
            Kirigami.Icon {
                source: row.icon.name
                Layout.preferredWidth: Kirigami.Units.iconSizes.medium
                Layout.preferredHeight: Kirigami.Units.iconSizes.medium
            }
            ColumnLayout {
                Layout.fillWidth: true
                spacing: Kirigami.Units.smallSpacing
                QQC2.Label {
                    Layout.fillWidth: true
                    text: row.text
                    textFormat: Text.PlainText
                    font.weight: Font.DemiBold
                    wrapMode: Text.Wrap
                }
                QQC2.Label {
                    Layout.fillWidth: true
                    visible: text.length > 0
                    text: row.subtitle
                    textFormat: Text.PlainText
                    wrapMode: Text.Wrap
                    color: row.connected ? Kirigami.Theme.positiveTextColor : Kirigami.Theme.textColor
                }
            }
            QQC2.Label {
                visible: row.width > Kirigami.Units.gridUnit * 28 && text.length > 0
                text: row.detail
                color: Kirigami.Theme.linkColor
            }
            Kirigami.Icon {
                source: row.mirrored ? "go-previous" : "go-next"
                Layout.preferredWidth: Kirigami.Units.iconSizes.small
                Layout.preferredHeight: Kirigami.Units.iconSizes.small
            }
        }
    }

    component SectionTitle: Kirigami.Heading {
        Layout.fillWidth: true
        Layout.topMargin: Kirigami.Units.largeSpacing
        level: 3
        wrapMode: Text.Wrap
    }

    QQC2.ToolButton {
        id: backButton
        objectName: "networkOverviewBack"
        visible: root.section !== "overview"
        text: root.title
        icon.name: mirrored ? "go-next" : "go-previous"
        onClicked: root.showOverview()
    }

    QQC2.ScrollView {
        id: overview
        objectName: "networkOverview"
        visible: root.section === "overview"
        anchors {
            top: parent.top
            left: parent.left
            right: parent.right
            bottom: parent.bottom
        }
        contentWidth: availableWidth
        clip: true

        ColumnLayout {
            width: overview.availableWidth
            spacing: Kirigami.Units.largeSpacing

            RowLayout {
                Layout.fillWidth: true
                SectionTitle {
                    text: i18n("Current connection")
                    Layout.topMargin: 0
                }
                QQC2.ToolButton {
                    text: i18n("Refresh")
                    display: QQC2.AbstractButton.IconOnly
                    icon.name: "view-refresh"
                    QQC2.ToolTip.text: text
                    QQC2.ToolTip.visible: hovered || activeFocus
                    onClicked: {
                        client.refreshStatus();
                        client.refreshVpn();
                    }
                }
            }

            Kirigami.InlineMessage {
                Layout.fillWidth: true
                visible: client.statusError.length > 0
                type: Kirigami.MessageType.Error
                text: i18n("Network status unavailable: %1", client.statusError)
            }

            QQC2.Frame {
                Layout.fillWidth: true
                padding: 0
                contentItem: ColumnLayout {
                    spacing: 0
                    OverviewRow {
                        id: currentConnection
                        objectName: "currentConnection"
                        readonly property bool hasDetails: connected && root.currentLink.type !== "bridge" && root.currentLink.name !== "lo"
                        icon.name: network.activeIcon
                        connected: root.currentLink !== null
                        text: {
                            if (!root.currentLink) {
                                if (client.statusError || root.backendData.online === true) return i18n("Connection unknown");
                                return root.backendData.online === false ? i18n("Not connected") : i18n("Checking connection…");
                            }
                            return root.currentLink.type === "wlan" ? i18n("Wi-Fi · %1", network.activeName)
                                : root.currentLink.type === "ether" ? i18n("Wired · %1", network.activeName)
                                : network.activeName;
                        }
                        subtitle: connected ? i18n("Connected") : ""
                        detail: hasDetails ? i18n("Details") : i18n("Networks")
                        onClicked: {
                            if (hasDetails) root.showConnection("conn_" + root.currentLink.name);
                            else root.showNetworks();
                        }
                    }
                    Kirigami.Separator {
                        Layout.fillWidth: true
                        visible: currentConnection.connected
                    }
                    GridLayout {
                        Layout.fillWidth: true
                        Layout.margins: Kirigami.Units.largeSpacing
                        visible: currentConnection.connected
                        columns: root.compact ? 1 : 2
                        QQC2.Label {
                            Layout.fillWidth: true
                            wrapMode: Text.Wrap
                            text: i18n("Receiving   ↓  %1", root.rate(root.currentLink?.rx_speed))
                        }
                        QQC2.Label {
                            Layout.fillWidth: true
                            wrapMode: Text.Wrap
                            text: i18n("Sending   ↑  %1", root.rate(root.currentLink?.tx_speed))
                        }
                    }
                }
            }

            SectionTitle { text: i18n("Where traffic goes") }

            QQC2.Frame {
                Layout.fillWidth: true
                padding: 0
                contentItem: ColumnLayout {
                    spacing: 0
                    QQC2.Label {
                        Layout.fillWidth: true
                        Layout.margins: Kirigami.Units.largeSpacing
                        textFormat: Text.PlainText
                        wrapMode: Text.Wrap
                        text: root.currentLink && network.activeGateway
                            ? i18n("Gateway on %1: %2", root.currentLink.name, network.activeGateway)
                            : i18n("No gateway reported")
                    }
                    Repeater {
                        model: vpnPane.profiles
                        delegate: ColumnLayout {
                            id: profileRow
                            required property var modelData
                            Layout.fillWidth: true
                            spacing: 0
                            Kirigami.Separator { Layout.fillWidth: true }
                            OverviewRow {
                                objectName: "overviewVpnProfile"
                                icon.name: "network-vpn"
                                text: i18n("VPN · %1", profileRow.modelData.name || profileRow.modelData.id)
                                connected: vpnPane.isEstablished(profileRow.modelData)
                                subtitle: [vpnPane.stateText(profileRow.modelData), vpnPane.tunnelText(profileRow.modelData)].filter(Boolean).join(" · ")
                                detail: i18n("Profile")
                                onClicked: root.showVpn(profileRow.modelData.id)
                            }
                        }
                    }
                    QQC2.Label {
                        Layout.fillWidth: true
                        Layout.margins: Kirigami.Units.largeSpacing
                        visible: vpnPane.profiles.length === 0
                        text: vpnPane.emptyProfilesText
                        wrapMode: Text.Wrap
                    }
                    Kirigami.Separator { Layout.fillWidth: true }
                    QQC2.Label {
                        Layout.fillWidth: true
                        Layout.margins: Kirigami.Units.largeSpacing
                        font: Kirigami.Theme.smallFont
                        wrapMode: Text.Wrap
                        text: i18n("The gateway and VPN settings do not confirm the actual routes used by traffic.")
                    }
                }
            }

            Kirigami.InlineMessage {
                Layout.fillWidth: true
                visible: vpnPane.errorVisible
                type: Kirigami.MessageType.Error
                text: i18n("VPN error: %1", vpnPane.errorDetail)
            }

            SectionTitle { text: i18n("Management") }

            QQC2.Frame {
                Layout.fillWidth: true
                padding: 0
                contentItem: ColumnLayout {
                    spacing: 0
                    OverviewRow {
                        objectName: "openNetworks"
                        text: i18n("Wi-Fi and other connections")
                        detail: i18n("Open network list")
                        icon.name: "network-wireless"
                        onClicked: root.showNetworks()
                    }
                    Kirigami.Separator { Layout.fillWidth: true }
                    OverviewRow {
                        objectName: "openVpnProfiles"
                        text: i18n("VPN profiles")
                        detail: i18n("Manage")
                        icon.name: "network-vpn"
                        onClicked: {
                            root.section = "profiles";
                            backButton.forceActiveFocus();
                            client.refreshVpn();
                        }
                    }
                }
            }
        }
    }

    QQC2.Dialog {
        id: wifiPrompt
        property string ssid
        property string iface
        function openForNetwork(network) {
            ssid = network.scanSsid;
            iface = network.iface;
            open();
        }
        title: i18n("Connect to %1", ssid)
        anchors.centerIn: parent
        modal: true
        standardButtons: QQC2.Dialog.Ok | QQC2.Dialog.Cancel
        contentItem: QQC2.TextField {
            id: passphrase
            placeholderText: i18n("Wi-Fi password")
            echoMode: TextInput.Password
            onAccepted: wifiPrompt.accept()
        }
        onOpened: passphrase.forceActiveFocus()
        onAccepted: client.connectWifi(ssid, passphrase.text, iface)
        onClosed: passphrase.clear()
    }

    RowLayout {
        anchors.fill: parent
        anchors.topMargin: backButton.height + Kirigami.Units.largeSpacing
        visible: root.section === "networks" || root.section === "connection"
        spacing: Kirigami.Units.largeSpacing

        // ==========================================
        // LEFT PANE: Connection List & Action Bar
        // ==========================================
        Item {
            id: leftPanel
            objectName: "networkList"
            visible: root.section === "networks"
            Layout.fillHeight: true
            Layout.fillWidth: true

            Kirigami.InlineMessage {
                id: listStatusError
                anchors.top: parent.top
                width: parent.width
                visible: client.statusError.length > 0
                type: Kirigami.MessageType.Error
                text: i18n("Network status unavailable: %1", client.statusError)
            }
            Kirigami.SearchField {
                id: searchField
                anchors {
                    left: parent.left
                    right: parent.right
                    top: listStatusError.visible ? listStatusError.bottom : parent.top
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
                        highlighted: root.selectedNetworkKey === model.key
                        Accessible.name: model.title + ", " + model.subtitle
                        onClicked: root.showConnection(model.key)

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
                                    textFormat: Text.PlainText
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
                    Accessible.name: i18n("Scan / Refresh")
                    display: QQC2.AbstractButton.IconOnly
                    QQC2.ToolTip.text: i18n("Scan / Refresh")
                    QQC2.ToolTip.visible: hovered
                    onClicked: {
                        client.refreshStatus();
                        client.scanWifi();
                    }
                }

                QQC2.ToolButton {
                    icon.name: "edit-clear-history"
                    Accessible.name: i18n("Flush DNS Cache")
                    display: QQC2.AbstractButton.IconOnly
                    QQC2.ToolTip.text: i18n("Flush DNS Cache")
                    QQC2.ToolTip.visible: hovered
                    onClicked: {
                        client.flushDns();
                    }
                }

                Item { Layout.fillWidth: true }

                LinkToggle {
                    id: wifiToggle
                    readonly property var wifiLink: {
                        const iface = String(root.wifi && root.wifi.interface ? root.wifi.interface : "");
                        for (let i = 0; i < root.links.length; i++) {
                            const l = root.links[i];
                            if (l && l.type === "wlan" && (!iface || l.name === iface)) {
                                return l;
                            }
                        }
                        return null;
                    }
                    link: wifiLink
                    display: QQC2.AbstractButton.IconOnly
                    icon.name: checked ? "network-wireless-on" : "network-wireless-off"
                    Accessible.name: checked ? i18n("Disconnect Wi-Fi") : i18n("Find Wi-Fi networks")
                    QQC2.ToolTip.text: checked ? i18n("Disconnect Wi-Fi") : i18n("Find Wi-Fi networks")
                    QQC2.ToolTip.visible: hovered
                    onToggleRequested: (up) => {
                        if (up) {
                            if (root.wifi.available) client.scanWifi()
                            else client.setRadio(true)
                        } else {
                            client.disconnectWifi(wifiLink.name)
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
            objectName: "connectionDetails"
            visible: root.section === "connection"
            Layout.fillWidth: true
            Layout.fillHeight: true

            property var selectedItem: null

            QQC2.ScrollView {
                id: connectionScroll
                anchors.fill: parent
                contentWidth: availableWidth
                clip: true

                ColumnLayout {
                    width: connectionScroll.availableWidth
                    spacing: Kirigami.Units.largeSpacing

                    Kirigami.InlineMessage {
                        Layout.fillWidth: true
                        Layout.leftMargin: Kirigami.Units.largeSpacing
                        Layout.rightMargin: Kirigami.Units.largeSpacing
                        Layout.topMargin: Kirigami.Units.largeSpacing
                        visible: Boolean(client.statusError) && client.statusError.length > 0
                        type: Kirigami.MessageType.Error
                        text: i18n("Network status unavailable: %1", client.statusError)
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
                                text: rightPanel.selectedItem?.type === "wifi"
                                    ? i18n("Wi-Fi · %1", rightPanel.selectedItem.title)
                                    : rightPanel.selectedItem?.title || ""
                                textFormat: Text.PlainText
                                font.pointSize: Kirigami.Theme.defaultFont.pointSize * 1.3
                                font.weight: Font.Bold
                                elide: Text.ElideRight
                                Layout.fillWidth: true
                            }

                            QQC2.Label {
                                text: {
                                    if (!rightPanel.selectedItem) return "";
                                    // Show the opaque provider ID as reported.
                                    const owner = rightPanel.selectedItem.provider;
                                    const status = rightPanel.selectedItem.isConnected ? i18n("Connected") : rightPanel.selectedItem.statusText;
                                    return owner ? status + " • " + owner : status;
                                }
                                textFormat: Text.PlainText
                                wrapMode: Text.Wrap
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
                                    enabled: rightPanel.selectedItem !== null
                                        && Boolean(rightPanel.selectedItem.scanSsid || rightPanel.selectedItem.provider)
                                    onClicked: {
                                        if (!rightPanel.selectedItem) return;
                                        if (rightPanel.selectedItem.isConnected) {
                                            if (rightPanel.selectedItem.type === "wifi") client.disconnectWifi(rightPanel.selectedItem.name);
                                            else client.executeLinkAction("disconnect", rightPanel.selectedItem.name,
                                                rightPanel.selectedItem.binding || "");
                                        } else if (rightPanel.selectedItem.type === "wifi") {
                                            const item = rightPanel.selectedItem
                                            if (item.known || item.security === "open" || item.security === "none") {
                                                client.connectWifi(item.scanSsid, "", item.iface)
                                            } else {
                                                wifiPrompt.openForNetwork(item)
                                            }
                                        } else {
                                            client.executeLinkAction("connect", rightPanel.selectedItem.name,
                                                rightPanel.selectedItem.binding || "");
                                        }
                                    }
                                }

                                QQC2.Button {
                                    text: i18n("Connect with a new password…")
                                    visible: network.canEnterNewPassword(rightPanel.selectedItem)
                                    onClicked: wifiPrompt.openForNetwork(rightPanel.selectedItem)
                                }

                                QQC2.Button {
                                    text: i18n("Reconfigure")
                                    icon.name: "view-refresh"
                                    visible: rightPanel.selectedItem?.type === "ethernet" && rightPanel.selectedItem.isConnected
                                    onClicked: {
                                        if (rightPanel.selectedItem) {
                                            client.executeLinkAction("reconfigure", rightPanel.selectedItem.name,
                                                rightPanel.selectedItem.binding || "");
                                        }
                                    }
                                }

                                QQC2.Button {
                                    text: i18n("Renew IP")
                                    icon.name: "network-connect"
                                    visible: Boolean(rightPanel.selectedItem && rightPanel.selectedItem.canRenew)
                                    onClicked: {
                                        if (rightPanel.selectedItem) {
                                            client.executeLinkAction("renew", rightPanel.selectedItem.name,
                                                rightPanel.selectedItem.binding || "");
                                        }
                                    }
                                }
                            }
                        }
                    }

                    Kirigami.Separator {
                        Layout.fillWidth: true
                        Layout.leftMargin: Kirigami.Units.largeSpacing
                        Layout.rightMargin: Kirigami.Units.largeSpacing
                        visible: rightPanel.selectedItem !== null
                    }

                    SectionTitle {
                        visible: rightPanel.selectedItem !== null
                        text: i18n("Connection settings")
                    }

                    Kirigami.FormLayout {
                        Layout.fillWidth: true
                        Layout.leftMargin: Kirigami.Units.largeSpacing
                        Layout.rightMargin: Kirigami.Units.largeSpacing
                        visible: rightPanel.selectedItem !== null

                        QQC2.Label {
                            Kirigami.FormData.label: i18n("Interface:")
                            text: rightPanel.selectedItem ? (rightPanel.selectedItem.iface || rightPanel.selectedItem.name) : ""
                            font.family: "monospace"
                        }

                        QQC2.Label {
                            Kirigami.FormData.label: i18n("Current Speed:")
                            text: rightPanel.selectedItem ? rightPanel.selectedItem.speed_text : ""
                            font.family: "monospace"
                            color: Kirigami.Theme.positiveTextColor
                            visible: Boolean(rightPanel.selectedItem?.isConnected)
                        }

                        RowLayout {
                            Kirigami.FormData.label: i18n("IPv4 Address:")
                            visible: Boolean(rightPanel.selectedItem?.ipv4_all)
                            Layout.fillWidth: true
                            spacing: Kirigami.Units.smallSpacing

                            QQC2.Label {
                                text: rightPanel.selectedItem ? rightPanel.selectedItem.ipv4_all : ""
                                Layout.fillWidth: true
                                wrapMode: Text.WrapAnywhere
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
                            visible: Boolean(rightPanel.selectedItem?.gateway)
                            Layout.fillWidth: true
                            spacing: Kirigami.Units.smallSpacing

                            QQC2.Label {
                                text: rightPanel.selectedItem ? rightPanel.selectedItem.gateway : ""
                                Layout.fillWidth: true
                                wrapMode: Text.WrapAnywhere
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
                            visible: Boolean(rightPanel.selectedItem?.dns)
                            Layout.fillWidth: true
                            spacing: Kirigami.Units.smallSpacing

                            QQC2.Label {
                                text: rightPanel.selectedItem ? rightPanel.selectedItem.dns : ""
                                Layout.fillWidth: true
                                wrapMode: Text.WrapAnywhere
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
                            visible: Boolean(rightPanel.selectedItem?.mac)
                            Layout.fillWidth: true
                            spacing: Kirigami.Units.smallSpacing

                            QQC2.Label {
                                text: rightPanel.selectedItem ? rightPanel.selectedItem.mac : ""
                                Layout.fillWidth: true
                                wrapMode: Text.WrapAnywhere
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
                            visible: Boolean(rightPanel.selectedItem?.mtu)
                        }

                        QQC2.Label {
                            Kirigami.FormData.label: i18n("Security:")
                            text: (rightPanel.selectedItem && rightPanel.selectedItem.security) ? rightPanel.selectedItem.security.toUpperCase() : i18n("Open")
                            visible: Boolean(rightPanel.selectedItem && rightPanel.selectedItem.type === "wifi" && rightPanel.selectedItem.security)
                        }
                    }

                    Kirigami.PlaceholderMessage {
                        Layout.fillWidth: true
                        Layout.fillHeight: true
                        visible: rightPanel.selectedItem === null
                        icon.name: "preferences-system-network"
                        text: i18n("Connection no longer available")
                    }

                    SectionTitle {
                        visible: rightPanel.selectedItem?.type === "wifi"
                        text: i18n("Change network")
                    }
                    QQC2.Label {
                        Layout.fillWidth: true
                        visible: rightPanel.selectedItem?.type === "wifi" && rightPanel.selectedItem.isConnected
                        text: i18n("Choosing another network on this interface replaces the current connection.")
                        wrapMode: Text.Wrap
                    }
                    QQC2.Button {
                        objectName: "chooseNetwork"
                        icon.name: "network-wireless"
                        text: i18n("Choose another network")
                        onClicked: root.showNetworks()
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
        anchors.topMargin: backButton.height + Kirigami.Units.largeSpacing
        visible: root.section === "profiles" || root.section === "vpn"
        spacing: Kirigami.Units.largeSpacing

        readonly property var profiles: client.vpnProfiles
        readonly property var sas: client.vpnSas
        readonly property var service: client.vpnService
        readonly property var personal: client.personalCerts
        readonly property var authorities: client.caCerts
        readonly property bool diagnosticsRequested: selectedId.length > 0 && client.diagnosticsProfile === selectedId
        readonly property var diagnostics: diagnosticsRequested ? client.vpnDiagnostics : []
        readonly property string diagnosticsStatus: diagnosticsRequested ? client.vpnDiagnosticsStatus : ""
        readonly property bool statesKnown: client.vpnStatesKnown
        readonly property bool serviceKnown: service.active !== undefined
        readonly property bool serviceActive: service.active === true
        readonly property string errorDetail: client.vpnError || service.error || ""
        readonly property bool errorVisible: errorDetail.length > 0
        readonly property string emptyProfilesText: i18n("No VPN profiles to display")
        readonly property bool certificatesLoaded: client.certificatesLoaded

        property string requestedProfileId: ""
        readonly property var selectedProfile: vpnPresentation.findProfile(profiles, requestedProfileId)
        readonly property string selectedId: selectedProfile ? String(selectedProfile.id || "") : ""

        function canAct(id, verb) {
            return vpnPresentation.canAct(client.vpnActions, id, verb);
        }

        function saFor(profile) {
            return vpnPresentation.stateFor(sas, profile, statesKnown);
        }

        function stateText(profile) {
            if (client.vpnBusy && client.pendingProfile === profile?.id) return i18n("Operation in progress…");
            return vpnPresentation.stateText(sas, profile, statesKnown,
                i18n("Connected"), i18n("Not connected"), i18n("State unknown"));
        }

        function tunnelText(profile) {
            const mode = profileField(profile, "mode");
            if (mode === "full") return i18n("Full tunnel");
            if (mode === "split") {
                const subnets = joinField(profile, "remote_ts");
                return subnets.length > 0 ? i18n("Split tunnel • %1", subnets) : i18n("Split tunnel");
            }
            return mode;
        }

        function isEstablished(profile) {
            return saFor(profile)?.state === "ESTABLISHED";
        }

        function loadSelectedDiagnostics() {
            if (selectedId.length > 0) {
                client.loadVpnDiagnostics(selectedId);
            }
        }

        function certOptions(list) {
            const options = [{ label: i18n("Not selected"), value: "" }];
            for (let i = 0; i < list.length; i++) {
                const cert = list[i] || {};
                const id = String(cert.id || "");
                const fingerprint = id.replace(/^sha256:/i, "");
                const subject = cert.subject ? i18n("%1… — %2", fingerprint.slice(0, 12), cert.subject) : id;
                const label = cert.expired
                    ? i18n("%1 (expired)", subject)
                    : subject;
                options.push({ label: label, value: id });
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
            case "error":
                return Kirigami.Theme.negativeTextColor;
            case "4":
            case "warning":
                return Kirigami.Theme.neutralTextColor;
            default:
                return Kirigami.Theme.textColor;
            }
        }

        function formatEntryTime(ts) {
            const micros = Number(ts || 0);
            if (!isFinite(micros) || micros <= 0) {
                return "";
            }
            return new Date(micros / 1000).toLocaleString();
        }

        onProfilesChanged: {
            if (requestedProfileId && !vpnPresentation.findProfile(profiles, requestedProfileId)) {
                requestedProfileId = "";
            }
        }

        onSelectedIdChanged: {
            client.loadVpnDiagnostics(selectedId);
        }

        // ---------- LEFT PANE: profile list ----------
        Item {
            objectName: "vpnProfiles"
            visible: root.section === "profiles"
            Layout.fillHeight: true
            Layout.fillWidth: true

            ColumnLayout {
                anchors.fill: parent
                spacing: Kirigami.Units.smallSpacing

                Kirigami.InlineMessage {
                    Layout.fillWidth: true
                    visible: vpnPane.errorVisible
                    type: Kirigami.MessageType.Error
                    text: i18n("VPN error: %1", vpnPane.errorDetail)
                    actions: Kirigami.Action {
                        text: i18n("Dismiss")
                        icon.name: "dialog-close"
                        onTriggered: client.clearVpnError()
                    }
                }

                Kirigami.InlineMessage {
                    Layout.fillWidth: true
                    visible: vpnPane.serviceKnown && !vpnPane.serviceActive
                    type: Kirigami.MessageType.Information
                    text: i18n("The VPN service is not running: %1", (vpnPane.serviceActive ? "active" : "inactive"))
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
                            highlighted: vpnPane.selectedId === modelData.id
                            Accessible.name: String(modelData.name || modelData.id) + ", " + vpnPane.stateText(modelData)
                            onClicked: root.showVpn(modelData.id)

                            contentItem: RowLayout {
                                spacing: Kirigami.Units.smallSpacing

                                Kirigami.Icon {
                                    source: "network-vpn"
                                    color: vpnPane.isEstablished(modelData)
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
                                        font.weight: vpnPane.isEstablished(modelData) ? Font.DemiBold : Font.Normal
                                        text: String(modelData.name || modelData.id || "")
                                        textFormat: Text.PlainText
                                    }

                                    QQC2.Label {
                                        Layout.fillWidth: true
                                        elide: Text.ElideRight
                                        font: Kirigami.Theme.smallFont
                                        text: vpnPane.stateText(modelData)
                                        color: vpnPane.isEstablished(modelData)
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
                            text: vpnPane.emptyProfilesText
                        }
                    }
                }

                Kirigami.InlineMessage {
                    id: importError
                    Layout.fillWidth: true
                    type: Kirigami.MessageType.Error
                    showCloseButton: true
                    visible: false
                }

                Dialogs.FileDialog {
                    id: vpnProfileDialog
                    title: i18n("Import Windows VPNProfile")
                    nameFilters: [i18n("VPNProfile XML files (*.xml *.XML)")]
                    onAccepted: {
                        const draft = client.importVpnProfile(selectedFile);
                        if (draft.error) {
                            importError.text = i18n("Could not import VPN profile: %1", draft.error);
                            importError.visible = true;
                            return;
                        }
                        profileEditor.openForProfile(null, draft);
                    }
                }

                RowLayout {
                    Layout.fillWidth: true
                    spacing: Kirigami.Units.smallSpacing

                    QQC2.Button {
                        text: i18n("New Profile")
                        icon.name: "list-add"
                        enabled: vpnPane.canAct("", "save")
                        onClicked: profileEditor.openForProfile(null)
                    }

                    QQC2.ToolButton {
                        text: i18n("Import XML…")
                        icon.name: "document-import"
                        display: QQC2.AbstractButton.IconOnly
                        QQC2.ToolTip.text: vpnProfileDialog.title
                        QQC2.ToolTip.visible: hovered || activeFocus
                        enabled: vpnPane.canAct("", "save")
                        onClicked: {
                            importError.visible = false;
                            vpnProfileDialog.open();
                        }
                    }

                    QQC2.ToolButton {
                        icon.name: "view-refresh"
                        display: QQC2.AbstractButton.IconOnly
                        QQC2.ToolTip.text: i18n("Refresh VPN state")
                        QQC2.ToolTip.visible: hovered
                        onClicked: {
                            client.refreshVpn();
                        }
                    }

                    Item { Layout.fillWidth: true }
                }

                QQC2.Button {
                    Layout.fillWidth: true
                    visible: client.vpnObservationSupported
                    text: i18n("Check VPN snapshot…")
                    icon.name: "view-preview"
                    onClicked: observationDialog.open()
                }
            }
        }

        // ---------- RIGHT PANE: selected profile ----------
        Item {
            objectName: "vpnDetails"
            visible: root.section === "vpn"
            Layout.fillWidth: true
            Layout.fillHeight: true

            QQC2.ScrollView {
                id: vpnScroll
                anchors.fill: parent
                contentWidth: availableWidth
                clip: true

                ColumnLayout {
                    width: vpnScroll.availableWidth
                    spacing: Kirigami.Units.largeSpacing

                    Kirigami.InlineMessage {
                        Layout.fillWidth: true
                        visible: vpnPane.serviceKnown && !vpnPane.serviceActive
                        type: Kirigami.MessageType.Information
                        text: i18n("The VPN service is not running: %1", (vpnPane.serviceActive ? "active" : "inactive"))
                    }

                    RowLayout {
                        Layout.fillWidth: true
                        Layout.leftMargin: Kirigami.Units.largeSpacing
                        Layout.rightMargin: Kirigami.Units.largeSpacing
                        Layout.topMargin: Kirigami.Units.largeSpacing
                        spacing: Kirigami.Units.smallSpacing
                        visible: vpnPane.errorVisible

                        Kirigami.InlineMessage {
                            visible: vpnPane.errorVisible
                            Layout.fillWidth: true
                            type: Kirigami.MessageType.Error
                            text: i18n("VPN error: %1", vpnPane.errorDetail)
                        }

                        QQC2.ToolButton {
                            icon.name: "dialog-close"
                            display: QQC2.AbstractButton.IconOnly
                            QQC2.ToolTip.text: i18n("Dismiss")
                            QQC2.ToolTip.visible: hovered
                            onClicked: client.clearVpnError()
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
                            color: vpnPane.isEstablished(vpnPane.selectedProfile)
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
                                textFormat: Text.PlainText
                                text: vpnPane.selectedProfile
                                    ? i18n("VPN · %1", vpnPane.selectedProfile.name || vpnPane.selectedProfile.id)
                                    : ""
                            }

                            QQC2.Label {
                                Layout.fillWidth: true
                                font.pointSize: Kirigami.Theme.smallFont.pointSize
                                textFormat: Text.PlainText
                                wrapMode: Text.Wrap
                                color: vpnPane.isEstablished(vpnPane.selectedProfile)
                                    ? Kirigami.Theme.positiveTextColor
                                    : Kirigami.Theme.disabledTextColor
                                text: {
                                    if (vpnPane.selectedProfile === null) {
                                        return "";
                                    }
                                    if (client.vpnBusy && client.pendingProfile === vpnPane.selectedId)
                                        return vpnPane.stateText(vpnPane.selectedProfile);
                                    const sa = vpnPane.saFor(vpnPane.selectedProfile);
                                    if (sa?.state === "ESTABLISHED") {
                                        const local = sa ? String(sa.local_ip || "") : "";
                                        const remote = sa ? String(sa.remote_ip || "") : "";
                                        return (local.length > 0 || remote.length > 0)
                                            ? i18n("Connected • local %1, remote %2", local, remote)
                                            : i18n("Connected");
                                    }
                                    return vpnPane.stateText(vpnPane.selectedProfile);
                                }
                            }

                            Flow {
                                Layout.fillWidth: true
                                spacing: Kirigami.Units.smallSpacing

                                QQC2.Button {
                                    objectName: "connectVpn"
                                    icon.name: "network-connect"
                                    text: i18n("Connect VPN")
                                    visible: !vpnPane.isEstablished(vpnPane.selectedProfile) || enabled
                                    enabled: vpnPane.canAct(vpnPane.selectedId, "connect")
                                    onClicked: {
                                        client.connectVpn(vpnPane.selectedId);
                                    }
                                }

                                QQC2.Button {
                                    objectName: "disconnectVpn"
                                    icon.name: "network-disconnect"
                                    text: i18n("Disconnect VPN")
                                    visible: vpnPane.isEstablished(vpnPane.selectedProfile) || enabled
                                    enabled: vpnPane.canAct(vpnPane.selectedId, "disconnect")
                                    onClicked: {
                                        client.disconnectVpn(vpnPane.selectedId);
                                    }
                                }

                                QQC2.Button {
                                    icon.name: "document-edit"
                                    text: i18n("Edit")
                                    enabled: vpnPane.selectedId.length > 0 && vpnPane.canAct(vpnPane.selectedId, "save")
                                    onClicked: profileEditor.openForProfile(vpnPane.selectedProfile)
                                }

                                QQC2.Button {
                                    icon.name: "edit-delete"
                                    text: i18n("Delete")
                                    enabled: vpnPane.canAct(vpnPane.selectedId, "delete")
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

                    SectionTitle {
                        visible: vpnPane.selectedProfile !== null
                        text: i18n("How this VPN works")
                    }

                    Kirigami.FormLayout {
                        Layout.fillWidth: true
                        Layout.leftMargin: Kirigami.Units.largeSpacing
                        Layout.rightMargin: Kirigami.Units.largeSpacing
                        visible: vpnPane.selectedProfile !== null

                        QQC2.Label {
                            Kirigami.FormData.label: i18n("Tunnel:")
                            Layout.fillWidth: true
                            visible: text.length > 0
                            textFormat: Text.PlainText
                            wrapMode: Text.Wrap
                            text: vpnPane.tunnelText(vpnPane.selectedProfile)
                        }

                        QQC2.Label {
                            Kirigami.FormData.label: i18n("Gateway:")
                            font.family: "monospace"
                            visible: text.length > 0
                            text: vpnPane.profileField(vpnPane.selectedProfile, "gateway")
                            Layout.fillWidth: true
                            textFormat: Text.PlainText
                            wrapMode: Text.Wrap
                        }

                        QQC2.Label {
                            Kirigami.FormData.label: i18n("Server identity:")
                            font.family: "monospace"
                            visible: text.length > 0
                            text: vpnPane.profileField(vpnPane.selectedProfile, "server_id")
                            Layout.fillWidth: true
                            textFormat: Text.PlainText
                            wrapMode: Text.Wrap
                        }

                        QQC2.Label {
                            Kirigami.FormData.label: i18n("Local identity:")
                            font.family: "monospace"
                            visible: text.length > 0
                            text: vpnPane.profileField(vpnPane.selectedProfile, "local_id")
                            Layout.fillWidth: true
                            textFormat: Text.PlainText
                            wrapMode: Text.Wrap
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
                            Kirigami.FormData.label: i18n("Certificate:")
                            Layout.fillWidth: true
                            visible: text.length > 0
                            textFormat: Text.PlainText
                            wrapMode: Text.Wrap
                            text: {
                                const id = vpnPane.profileField(vpnPane.selectedProfile, "cert_id");
                                if (!id) return "";
                                return vpnPane.certOptions(vpnPane.personal).find(cert => cert.value === id)?.label || id;
                            }
                        }

                        QQC2.Label {
                            Kirigami.FormData.label: i18n("IKE proposal:")
                            font.family: "monospace"
                            visible: text.length > 0
                            text: vpnPane.profileField(vpnPane.selectedProfile, "proposals_ike")
                            Layout.fillWidth: true
                            textFormat: Text.PlainText
                            wrapMode: Text.WrapAnywhere
                        }

                        QQC2.Label {
                            Kirigami.FormData.label: i18n("ESP proposal:")
                            font.family: "monospace"
                            visible: text.length > 0
                            text: vpnPane.profileField(vpnPane.selectedProfile, "proposals_esp")
                            Layout.fillWidth: true
                            textFormat: Text.PlainText
                            wrapMode: Text.WrapAnywhere
                        }

                        QQC2.Label {
                            Kirigami.FormData.label: i18n("DNS servers:")
                            font.family: "monospace"
                            visible: text.length > 0
                            text: vpnPane.joinField(vpnPane.selectedProfile, "dns")
                            Layout.fillWidth: true
                            textFormat: Text.PlainText
                            wrapMode: Text.Wrap
                        }

                        QQC2.Label {
                            Kirigami.FormData.label: i18n("Dead peer detection:")
                            font.family: "monospace"
                            visible: text.length > 0
                            text: vpnPane.profileField(vpnPane.selectedProfile, "dpd_delay")
                        }

                        QQC2.Label {
                            Kirigami.FormData.label: i18n("Always On:")
                            visible: vpnPane.selectedProfile?.always_on !== undefined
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

                    SectionTitle {
                        visible: vpnPane.selectedProfile !== null
                        text: i18n("Routing")
                    }
                    QQC2.Label {
                        Layout.fillWidth: true
                        visible: vpnPane.selectedProfile !== null
                        wrapMode: Text.Wrap
                        text: i18n("The VPN profile describes the intended routing. Actual routes are not verified.")
                    }
                    QQC2.Button {
                        objectName: "showNetworkStatus"
                        text: i18n("View network status")
                        icon.name: "preferences-system-network"
                        onClicked: root.showOverview()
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
                                text: i18n("strongSwan events")
                                font.weight: Font.DemiBold
                            }

                            QQC2.ToolButton {
                                icon.name: "view-refresh"
                                display: QQC2.AbstractButton.IconOnly
                                QQC2.ToolTip.text: i18n("Reload event labels")
                                QQC2.ToolTip.visible: hovered
                                onClicked: vpnPane.loadSelectedDiagnostics()
                            }
                        }

                        QQC2.Label {
                            Layout.fillWidth: true
                            visible: vpnPane.diagnosticsStatus !== "ready"
                            wrapMode: Text.WordWrap
                            color: Kirigami.Theme.disabledTextColor
                            text: {
                                switch (vpnPane.diagnosticsStatus) {
                                case "loading": return i18n("Loading events…")
                                case "empty": return i18n("No events were reported for this profile.")
                                case "noOperation": return i18n("No VPN operation was confirmed in this session.")
                                case "absent": return i18n("The VPN operation or profile was not found.")
                                case "denied": return i18n("Access to VPN diagnostics was denied.")
                                case "unavailable": return i18n("VPN diagnostics are unavailable.")
                                default: return i18n("Events have not been loaded.")
                                }
                            }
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
                                    text: String(modelData.message || "vpn-event")
                                    textFormat: Text.PlainText
                                }
                            }
                        }
                    }

                    Kirigami.PlaceholderMessage {
                        Layout.fillWidth: true
                        Layout.fillHeight: true
                        visible: vpnPane.selectedProfile === null
                        icon.name: "network-vpn"
                        text: i18n("VPN profile no longer available")
                    }
                }
            }
        }
    }

    Kirigami.Dialog {
        id: observationDialog
        title: i18n("Administrative VPN snapshot")
        preferredWidth: Kirigami.Units.gridUnit * 26
        standardButtons: Kirigami.Dialog.Close
        onClosed: client.vpnObservationReference = ""

        ObservationForm {
            source: client
        }
    }

    component ObservationForm: ColumnLayout {
        id: form
        required property var source
        spacing: Kirigami.Units.smallSpacing

        QQC2.Label {
            Layout.fillWidth: true
            wrapMode: Text.WordWrap
            text: i18n("Enter the reference provided by your administrator. Each check requires separate authorization. A snapshot does not show connection status or network reachability.")
        }

        QQC2.TextField {
            objectName: "observationReference"
            Layout.fillWidth: true
            Accessible.name: i18n("Administrative VPN reference")
            placeholderText: i18n("Administrative VPN reference")
            enabled: form.source.vpnObservationSupported
            text: form.source.vpnObservationReference
            onTextChanged: form.source.vpnObservationReference = text
        }

        QQC2.Button {
            objectName: "observeOnce"
            text: i18n("Check once")
            enabled: form.source.canObserveVpn
            onClicked: form.source.observeVpn()
        }

        QQC2.Label {
            objectName: "observationResult"
            Layout.fillWidth: true
            wrapMode: Text.WordWrap
            visible: text.length > 0
            text: {
                switch (form.source.vpnObservationStatus) {
                case "loading": return i18n("Requesting snapshot…")
                case "Installed": return i18n("Snapshot: Installed — one installed security association pair was confirmed.")
                case "Absent": return i18n("Snapshot: Absent — no security association was found for this reference.")
                case "denied": return i18n("Access to this snapshot was denied.")
                case "unavailable": return i18n("The VPN snapshot service is unavailable.")
                case "invalidReference": return i18n("The service rejected this reference.")
                case "ambiguous": return i18n("The VPN state could not be determined unambiguously.")
                case "invalidResponse": return i18n("The service returned an invalid snapshot.")
                case "unsupported": return i18n("This service does not support VPN snapshots.")
                }
                if (!form.source.vpnObservationSupported)
                    return i18n("VPN snapshots are currently unavailable.")
                if (form.source.vpnObservationReference.length && !form.source.canObserveVpn)
                    return i18n("Use 1–64 ASCII letters, digits, dots, underscores or hyphens. Start with a letter or digit.")
                return ""
            }
        }
    }

    Kirigami.Dialog {
        id: deleteDialog

        property var target: null

        title: i18n("Delete VPN profile")

        standardButtons: Kirigami.Dialog.Cancel
        customFooterActions: [
            Kirigami.Action {
                text: i18n("Delete")
                icon.name: "edit-delete"
                enabled: Boolean(deleteDialog.target && vpnPane.canAct(deleteDialog.target.id, "delete"))
                onTriggered: deleteDialog.accept()
            }
        ]

        function openForProfile(profile) {
            target = profile;
            open();
        }

        onAccepted: {
            if (target && vpnPane.canAct(target.id, "delete")) {
                client.deleteVpnProfile(String(target.id || ""));
            }
        }

        QQC2.Label {
            text: deleteDialog.target
                ? i18n("The profile “%1” will be removed.", String(deleteDialog.target.name || deleteDialog.target.id || ""))
                : ""
            wrapMode: Text.WordWrap
        }
    }

    Kirigami.Dialog {
        id: profileEditor

        property var profileIdentity: vpnPresentation.editorIdentity(null)
        property var importedProfile: null
        readonly property bool isImport: importedProfile !== null
        readonly property bool isNewProfile: profileIdentity.id.length === 0
        readonly property bool profileMissing: !isNewProfile
            && !vpnPresentation.findProfile(vpnPane.profiles, profileIdentity.id)
        property bool settingsReported: true
        property bool saveFailed: false
        property string eapSecret: ""

        readonly property bool missingName: nameField.text.trim().length === 0
        readonly property bool missingGateway: gatewayField.text.trim().length === 0
        readonly property bool missingServerId: serverIdField.text.trim().length === 0 || (isImport && !serverIdVerified.checked)
        readonly property bool missingCa: caPicker.currentValue.length === 0 || (isImport && caPicker.currentIndex() === 0)
        readonly property bool missingCert: certPicker.currentValue.length === 0 || (isImport && certPicker.currentIndex() === 0)
        readonly property var splitSubnets: subnetsToList(remoteTsField.text)
        readonly property bool missingSubnets: modePicker.currentValue === "split"
            && (splitSubnets.length === 0 || (isImport && !client.validImportedSubnets(splitSubnets)))
        readonly property var saveState: vpnPresentation.editorSaveState(profileEditor, client.vpnActions)

        title: isNewProfile ? i18n("New VPN profile") : i18n("Edit VPN profile")
        padding: Kirigami.Units.largeSpacing
        preferredWidth: Kirigami.Units.gridUnit * 30
        standardButtons: Kirigami.Dialog.NoButton

        function subnetsToList(text) {
            return text.split(/[\s,]+/).filter(function (item) {
                return item.length > 0;
            });
        }

        function openForProfile(profile, draft) {
            importError.visible = false;
            profileIdentity = vpnPresentation.editorIdentity(profile);
            importedProfile = draft || null;
            serverIdVerified.checked = false;
            saveFailed = false;
            profile = draft || profile;
            if (profile) {
                // vpn_status only publishes identifiers, so a stored profile may arrive bare.
                settingsReported = profile.gateway !== undefined;
                nameField.text = String(profile.name || "");
                gatewayField.text = String(profile.gateway || "");
                serverIdField.text = String(profile.server_id || "");
                localIdField.text = String(profile.local_id || "");
                authPicker.currentValue = String(profile.auth || "cert");
                certPicker.currentValue = isImport ? "" : String(profile.cert_id || "");
                caPicker.currentValue = isImport ? "" : String(profile.ca_id || "");
                ikeField.text = String(profile.proposals_ike || "");
                espField.text = String(profile.proposals_esp || "");
                modePicker.currentValue = String(profile.mode || "full");
                remoteTsField.text = (profile.remote_ts && profile.remote_ts.length) ? profile.remote_ts.join(", ") : "";
                dnsField.text = (profile.dns && profile.dns.length) ? profile.dns.join(", ") : "";
                dpdField.text = isImport ? "30s" : String(profile.dpd_delay || "");
                alwaysOnCheck.checked = !isImport && Boolean(profile.always_on);
            } else {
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
            client.refreshCertificates();
            open();
        }

        function save() {
            if (!saveState.canSave) {
                return;
            }
            saveFailed = false;
            const body = Object.assign({}, profileIdentity, {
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
                "remote_ts": modePicker.currentValue === "split" ? splitSubnets : [],
                "dns": subnetsToList(dnsField.text),
                "dpd_delay": dpdField.text.trim(),
                "always_on": !isImport && alwaysOnCheck.checked
            });
            client.saveVpnProfile(body, authPicker.currentValue === "eap-tls" ? eapSecret : "");
        }

        onClosed: {
            profileIdentity = vpnPresentation.editorIdentity(null);
            importedProfile = null;
            secretField.text = "";
            eapSecret = "";
        }

        ColumnLayout {
            spacing: Kirigami.Units.smallSpacing

            Kirigami.InlineMessage {
                Layout.fillWidth: true
                type: Kirigami.MessageType.Error
                visible: text.length > 0
                text: profileEditor.profileMissing
                    ? i18n("This VPN profile is no longer available.")
                    : profileEditor.saveFailed ? i18n("Could not save the VPN profile.") : ""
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
                visible: profileEditor.isImport
                type: Kirigami.MessageType.Information
                text: i18n("Connect manually after login. Windows Always On and pre-login device tunnels are not supported.")
            }

            Kirigami.InlineMessage {
                Layout.fillWidth: true
                type: Kirigami.MessageType.Information
                visible: text.length > 0
                text: {
                    if (!profileEditor.saveState.showRequirements) return "";
                    const reasons = [];
                    if (profileEditor.missingName) {
                        reasons.push(i18n("a profile name"));
                    }
                    if (profileEditor.missingGateway) {
                        reasons.push(i18n("a gateway address"));
                    }
                    if (profileEditor.missingServerId) {
                        reasons.push(profileEditor.isImport ? i18n("a verified server identity") : i18n("a server identity"));
                    }
                    if (profileEditor.missingCa) {
                        reasons.push(i18n("a certificate authority"));
                    }
                    if (profileEditor.missingCert) {
                        reasons.push(profileEditor.isImport ? i18n("a machine certificate") : i18n("a client certificate"));
                    }
                    if (profileEditor.missingSubnets) {
                        reasons.push(profileEditor.isImport
                            ? i18n("IPv4 subnets with prefixes /1 to /32 that leave some addresses outside the tunnel")
                            : i18n("at least one subnet for a split tunnel"));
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
                    onTextEdited: serverIdVerified.checked = false
                    Kirigami.FormData.label: i18n("Gateway:")
                    Layout.fillWidth: true
                    placeholderText: i18n("vpn.example.com")
                }

                QQC2.TextField {
                    id: serverIdField
                    onTextEdited: serverIdVerified.checked = false
                    Kirigami.FormData.label: i18n("Server identity:")
                    Layout.fillWidth: true
                    placeholderText: i18n("vpn.example.com")
                }

                QQC2.CheckBox {
                    id: serverIdVerified
                    visible: profileEditor.isImport
                    enabled: serverIdField.text.trim().length > 0 && !profileEditor.missingGateway
                    text: i18n("I verified the suggested server identity")
                }

                QQC2.TextField {
                    id: localIdField
                    Kirigami.FormData.label: i18n("Local identity:")
                    Layout.fillWidth: true
                    placeholderText: i18n("user@example.com")
                }

                ListPicker {
                    id: authPicker
                    enabled: !profileEditor.isImport
                    Kirigami.FormData.label: i18n("Authentication:")
                    options: [
                        { label: i18n("Client certificate"), value: "cert" },
                        { label: i18n("EAP-TLS"), value: "eap-tls" }
                    ]
                    currentValue: "cert"
                }

                ListPicker {
                    id: certPicker
                    Kirigami.FormData.label: profileEditor.isImport ? i18n("Machine certificate:") : i18n("Certificate:")
                    options: vpnPane.certOptions(vpnPane.personal)
                    currentValue: ""
                    allowReload: true
                    onOpenRequested: client.refreshCertificates()
                }

                ListPicker {
                    id: caPicker
                    Kirigami.FormData.label: i18n("Certificate authority:")
                    options: vpnPane.certOptions(vpnPane.authorities)
                    currentValue: ""
                    allowReload: true
                    onOpenRequested: client.refreshCertificates()
                }

                QQC2.Label {
                    Layout.fillWidth: true
                    visible: profileEditor.isImport
                    wrapMode: Text.Wrap
                    textFormat: Text.PlainText
                    text: i18n("The helper requires both certificate files to be named niti-<SHA256 hex>.pem using each certificate’s full fingerprint without the sha256: prefix. Other filenames may appear in the list but will not work. strongSwan must already have the machine certificate’s private key.")
                }

                QQC2.TextField {
                    id: secretField
                    Kirigami.FormData.label: i18n("EAP secret:")
                    Layout.fillWidth: true
                    visible: authPicker.currentValue === "eap-tls"
                    echoMode: TextInput.Password
                    placeholderText: i18n("Not stored in this milestone")
                    onTextChanged: profileEditor.eapSecret = text
                }

                QQC2.Label {
                    Layout.fillWidth: true
                    visible: authPicker.currentValue === "eap-tls"
                    wrapMode: Text.WordWrap
                    color: Kirigami.Theme.disabledTextColor
                    text: i18n("The Niti secret channel is not available yet, so a profile cannot store an EAP secret. Clear the field and save to store the profile without one.")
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
                    enabled: !profileEditor.isImport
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

                QQC2.Label {
                    Layout.fillWidth: true
                    visible: profileEditor.isImport
                    wrapMode: Text.Wrap
                    textFormat: Text.PlainText
                    text: {
                        const draft = profileEditor.importedProfile;
                        if (!draft) return "";
                        const notes = [i18n("DNS servers are saved as metadata only. The helper does not apply split DNS, DNS suffixes, DNS registration or trusted network detection.")];
                        if (draft.domain_name) notes.push(i18n("DNS domain: %1", draft.domain_name));
                        if (draft.dns_suffix) notes.push(i18n("DNS suffix: %1", draft.dns_suffix));
                        if (draft.register_dns) notes.push(i18n("The XML requests DNS registration."));
                        if (draft.trusted_network) notes.push(i18n("Trusted network: %1", draft.trusted_network));
                        return notes.join("\n");
                    }
                }

                QQC2.TextField {
                    id: dpdField
                    Kirigami.FormData.label: i18n("Dead peer detection:")
                    Layout.fillWidth: true
                    placeholderText: i18n("30s")
                }

                QQC2.CheckBox {
                    id: alwaysOnCheck
                    visible: !profileEditor.isImport
                    Kirigami.FormData.label: i18n("Always On:")
                    text: i18n("Reconnect automatically")
                }
            }
        }

        customFooterActions: [
            Kirigami.Action {
                text: profileEditor.isNewProfile ? i18n("Create") : i18n("Save")
                icon.name: "dialog-ok-apply"
                enabled: profileEditor.saveState.canSave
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
            QQC2.ToolTip.visible: picker.allowReload && currentIndex > 0 && (hovered || activeFocus)
            QQC2.ToolTip.text: picker.currentValue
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
