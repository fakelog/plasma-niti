import QtQuick
import QtQuick.Layouts
import QtQuick.Controls as QQC2
import org.kde.kirigami as Kirigami
import org.kde.coreaddons as KCoreAddons
import org.kde.kquickcontrolsaddons as KQuickControlsAddons
import org.kde.plasma.components as PlasmaComponents3
import org.kde.plasma.extras as PlasmaExtras

PlasmaExtras.ExpandableListItem {
    id: root

    property var itemData: ({})
    property var fullRepresentation: null
    property string itemKey: ""

    signal connectRequested(string type, string name, string password)
    signal disconnectRequested(string type, string name)
    signal actionRequested(string action, string name)
    signal configureRequested()
    signal vpnDiagnosticsRequested(string profileId)
    signal vpnEditRequested(string profileId)
    signal vpnDeleteRequested(string profileId)

    readonly property bool isConnected: itemData.isConnected || false
    readonly property bool isWifi: itemData.type === "wifi"
    readonly property bool isVpn: itemData.type === "vpn"
    readonly property bool isSecured: Boolean(itemData.security && itemData.security !== "open" && itemData.security !== "none")

    icon: itemData.icon || (isVpn ? "network-vpn-symbolic" : (isWifi ? "network-wireless" : "network-wired"))
    title: itemData.title || ""
    subtitle: {
        if (isVpn) {
            let parts = [];
            if (isConnected) {
                parts.push(i18n("Connected"));
                if (itemData.ip) {
                    parts.push(itemData.ip);
                }
                if (itemData.modeText) {
                    parts.push(itemData.modeText);
                }
            } else {
                parts.push(itemData.statusText || i18n("Not connected"));
            }
            return parts.join(" • ");
        }
        if (isConnected) {
            const rx = itemData.rx_speed || 0;
            const tx = itemData.tx_speed || 0;
            const speedStr = i18nc("Download and upload rates in some unit per second", "↓ %1/s, ↑ %2/s",
                KCoreAddons.Format.formatByteSize(rx),
                KCoreAddons.Format.formatByteSize(tx));
            if (itemData.ip) {
                return itemData.ip + " • " + speedStr;
            }
            return speedStr;
        }
        if (isWifi && itemData.scanSsid) {
            const secStr = isSecured ? itemData.security.toUpperCase() : i18n("Open");
            return secStr + " • %" + (itemData.signal ?? 0);
        }
        return itemData.statusText || "";
    }

    property bool isUserCollapsing: true
    Component.onDestruction: {
        isUserCollapsing = false;
    }

    onItemExpanded: {
        if (fullRepresentation && itemKey) {
            fullRepresentation.setItemExpanded(itemKey, true);
        }
        if (isVpn) {
            root.vpnDiagnosticsRequested(root.itemData.vpnId || "");
        }
    }

    onItemCollapsed: {
        if (isUserCollapsing && fullRepresentation && itemKey) {
            fullRepresentation.setItemExpanded(itemKey, false);
        }
    }

    Component.onCompleted: {
        if (fullRepresentation && itemKey && fullRepresentation.isItemExpanded(itemKey)) {
            expand();
        }
    }

    contextualActions: [
        QQC2.Action {
            text: i18n("Configure…")
            icon.name: "configure"
            enabled: !root.isVpn
            onTriggered: root.configureRequested()
        },
        QQC2.Action {
            text: i18n("Edit Profile…")
            icon.name: "configure"
            enabled: root.isVpn && root.itemData.vpnCanEdit === true
            onTriggered: root.vpnEditRequested(root.itemData.vpnId || "")
        },
        QQC2.Action {
            text: i18n("Show Diagnostics")
            icon.name: "view-list-details"
            enabled: root.isVpn
            onTriggered: root.vpnDiagnosticsRequested(root.itemData.vpnId || "")
        },
        QQC2.Action {
            text: i18n("Delete Profile")
            icon.name: "edit-delete"
            enabled: root.isVpn && root.itemData.vpnCanDelete === true
            onTriggered: root.vpnDeleteRequested(root.itemData.vpnId || "")
        }
    ]

    // Default right action button (matches native plasma-nm)
    defaultActionButtonAction: QQC2.Action {
        icon.name: root.isConnected ? "network-disconnect-symbolic" : "network-connect-symbolic"
        text: root.isConnected ? i18n("Disconnect") : i18n("Connect")
        enabled: root.isVpn ? Boolean(root.itemData.vpnId && root.itemData.vpnCanToggle)
            : !root.isWifi || root.isConnected || Boolean(root.itemData.scanSsid)
        onTriggered: {
            if (root.isVpn) {
                if (!root.itemData.vpnId) {
                    return;
                }
                if (root.isConnected) {
                    root.disconnectRequested("vpn", root.itemData.vpnId);
                } else {
                    root.connectRequested("vpn", root.itemData.vpnId, "");
                }
                return;
            }
            if (root.isConnected) {
                root.disconnectRequested(root.itemData.type, root.itemData.name);
            } else if (root.isWifi) {
                if (root.isSecured && !root.itemData.known) {
                    root.expand();
                } else {
                    root.connectRequested("wifi", root.itemData.scanSsid, "");
                }
            } else {
                // Wired ethernet connect (bring up + DHCP renew)
                root.connectRequested("ethernet", root.itemData.name, "");
            }
        }
    }

    // Expanded accordion view
    customExpandedViewContent: Component {
        ColumnLayout {
            spacing: Kirigami.Units.smallSpacing

            KQuickControlsAddons.Clipboard {
                id: clipboard
            }

            // If it's a Wi-Fi network not yet connected: show inline password prompt
            RowLayout {
                visible: root.isWifi && !root.isConnected && Boolean(root.itemData.scanSsid)
                Layout.fillWidth: true
                spacing: Kirigami.Units.smallSpacing

                PlasmaComponents3.TextField {
                    id: pwdInput
                    Layout.fillWidth: true
                    placeholderText: i18n("Password…")
                    echoMode: showPwdBtn.checked ? TextInput.Normal : TextInput.Password
                    onAccepted: {
                        if (text.length > 0 || !root.isSecured) {
                            root.connectRequested("wifi", root.itemData.scanSsid, text);
                            root.collapse();
                        }
                    }
                }

                PlasmaComponents3.ToolButton {
                    id: showPwdBtn
                    checkable: true
                    icon.name: checked ? "visibility" : "hint"
                    PlasmaComponents3.ToolTip { text: i18n("Show password") }
                }

                PlasmaComponents3.Button {
                    text: i18n("Connect")
                    icon.name: "network-connect-symbolic"
                    enabled: pwdInput.text.length >= 8 || !root.isSecured
                    onClicked: {
                        root.connectRequested("wifi", root.itemData.scanSsid, pwdInput.text);
                        root.collapse();
                    }
                }
            }

            // If it's a connected (Wired or Wi-Fi): show clean network parameters
            GridLayout {
                visible: root.isConnected && !root.isVpn
                columns: 2
                rowSpacing: 2
                columnSpacing: Kirigami.Units.largeSpacing

                PlasmaComponents3.Label {
                    text: i18n("Speed:")
                    color: Kirigami.Theme.disabledTextColor
                    font.pointSize: Kirigami.Theme.smallFont.pointSize
                    visible: root.isConnected
                }
                PlasmaComponents3.Label {
                    text: i18nc("Download and upload rates in some unit per second", "↓ %1/s, ↑ %2/s",
                        KCoreAddons.Format.formatByteSize(root.itemData.rx_speed || 0),
                        KCoreAddons.Format.formatByteSize(root.itemData.tx_speed || 0))
                    font.family: "monospace"
                    font.pointSize: Kirigami.Theme.smallFont.pointSize
                    visible: root.isConnected
                }

                PlasmaComponents3.Label {
                    text: i18n("IPv4:")
                    color: Kirigami.Theme.disabledTextColor
                    font.pointSize: Kirigami.Theme.smallFont.pointSize
                    visible: Boolean(root.itemData.ip)
                }
                RowLayout {
                    spacing: Kirigami.Units.smallSpacing
                    visible: Boolean(root.itemData.ip)
                    PlasmaComponents3.Label {
                        text: root.itemData.ip || ""
                        font.family: "monospace"
                        font.pointSize: Kirigami.Theme.smallFont.pointSize
                    }
                    PlasmaComponents3.ToolButton {
                        icon.name: "edit-copy"
                        display: PlasmaComponents3.AbstractButton.IconOnly
                        implicitHeight: Kirigami.Units.gridUnit
                        implicitWidth: Kirigami.Units.gridUnit
                        PlasmaComponents3.ToolTip { text: i18n("Copy to clipboard") }
                        onClicked: clipboard.content = root.itemData.ip
                    }
                }

                PlasmaComponents3.Label {
                    text: i18n("Gateway:")
                    color: Kirigami.Theme.disabledTextColor
                    font.pointSize: Kirigami.Theme.smallFont.pointSize
                    visible: Boolean(root.itemData.gateway)
                }
                RowLayout {
                    spacing: Kirigami.Units.smallSpacing
                    visible: Boolean(root.itemData.gateway)
                    PlasmaComponents3.Label {
                        text: root.itemData.gateway || ""
                        font.family: "monospace"
                        font.pointSize: Kirigami.Theme.smallFont.pointSize
                    }
                    PlasmaComponents3.ToolButton {
                        icon.name: "edit-copy"
                        display: PlasmaComponents3.AbstractButton.IconOnly
                        implicitHeight: Kirigami.Units.gridUnit
                        implicitWidth: Kirigami.Units.gridUnit
                        PlasmaComponents3.ToolTip { text: i18n("Copy to clipboard") }
                        onClicked: clipboard.content = root.itemData.gateway
                    }
                }

                PlasmaComponents3.Label {
                    text: i18n("DNS:")
                    color: Kirigami.Theme.disabledTextColor
                    font.pointSize: Kirigami.Theme.smallFont.pointSize
                    visible: Boolean(root.itemData.dns && root.itemData.dns.length > 0)
                }
                RowLayout {
                    spacing: Kirigami.Units.smallSpacing
                    visible: Boolean(root.itemData.dns && root.itemData.dns.length > 0)
                    PlasmaComponents3.Label {
                        text: (root.itemData.dns && root.itemData.dns.join(", ")) || ""
                        font.family: "monospace"
                        font.pointSize: Kirigami.Theme.smallFont.pointSize
                    }
                    PlasmaComponents3.ToolButton {
                        icon.name: "edit-copy"
                        display: PlasmaComponents3.AbstractButton.IconOnly
                        implicitHeight: Kirigami.Units.gridUnit
                        implicitWidth: Kirigami.Units.gridUnit
                        PlasmaComponents3.ToolTip { text: i18n("Copy to clipboard") }
                        onClicked: clipboard.content = (root.itemData.dns && root.itemData.dns.join(", ")) || ""
                    }
                }

                PlasmaComponents3.Label {
                    text: i18n("Hardware address:")
                    color: Kirigami.Theme.disabledTextColor
                    font.pointSize: Kirigami.Theme.smallFont.pointSize
                    visible: Boolean(root.itemData.mac)
                }
                RowLayout {
                    spacing: Kirigami.Units.smallSpacing
                    visible: Boolean(root.itemData.mac)
                    PlasmaComponents3.Label {
                        text: root.itemData.mac || ""
                        font.family: "monospace"
                        font.pointSize: Kirigami.Theme.smallFont.pointSize
                    }
                    PlasmaComponents3.ToolButton {
                        icon.name: "edit-copy"
                        display: PlasmaComponents3.AbstractButton.IconOnly
                        implicitHeight: Kirigami.Units.gridUnit
                        implicitWidth: Kirigami.Units.gridUnit
                        PlasmaComponents3.ToolTip { text: i18n("Copy to clipboard") }
                        onClicked: clipboard.content = root.itemData.mac
                    }
                }
            }

            // Quick Actions (Reconfigure, Renew)
            RowLayout {
                visible: root.isConnected && !root.isWifi && !root.isVpn
                spacing: Kirigami.Units.smallSpacing

                PlasmaComponents3.Button {
                    text: i18n("Reconfigure")
                    icon.name: "view-refresh"
                    font.pointSize: Kirigami.Theme.smallFont.pointSize * 0.9
                    onClicked: root.actionRequested("reconfigure", root.itemData.name)
                }

                PlasmaComponents3.Button {
                    text: i18n("Renew IP")
                    icon.name: "network-connect"
                    visible: Boolean(root.itemData.canRenew)
                    font.pointSize: Kirigami.Theme.smallFont.pointSize * 0.9
                    onClicked: root.actionRequested("renew", root.itemData.name)
                }
            }

            ColumnLayout {
                visible: root.isVpn
                Layout.fillWidth: true
                spacing: Kirigami.Units.smallSpacing

                GridLayout {
                    visible: root.isConnected
                    columns: 2
                    rowSpacing: 2
                    columnSpacing: Kirigami.Units.largeSpacing

                    PlasmaComponents3.Label {
                        text: i18n("Internal IP:")
                        color: Kirigami.Theme.disabledTextColor
                        font.pointSize: Kirigami.Theme.smallFont.pointSize
                    }
                    PlasmaComponents3.Label {
                        text: root.itemData.ip || i18n("Not assigned")
                        font.family: "monospace"
                        font.pointSize: Kirigami.Theme.smallFont.pointSize
                    }

                    PlasmaComponents3.Label {
                        text: i18n("Server:")
                        color: Kirigami.Theme.disabledTextColor
                        font.pointSize: Kirigami.Theme.smallFont.pointSize
                        visible: Boolean(root.itemData.remoteIp)
                    }
                    PlasmaComponents3.Label {
                        text: root.itemData.remoteIp || ""
                        font.family: "monospace"
                        font.pointSize: Kirigami.Theme.smallFont.pointSize
                        visible: Boolean(root.itemData.remoteIp)
                    }

                    PlasmaComponents3.Label {
                        text: i18n("DNS:")
                        color: Kirigami.Theme.disabledTextColor
                        font.pointSize: Kirigami.Theme.smallFont.pointSize
                    }
                    PlasmaComponents3.Label {
                        Layout.fillWidth: true
                        text: (root.itemData.dns && root.itemData.dns.length > 0)
                            ? root.itemData.dns.join(", ")
                            : i18n("Not reported by the server")
                        font.family: "monospace"
                        font.pointSize: Kirigami.Theme.smallFont.pointSize
                        wrapMode: Text.WordWrap
                    }

                    PlasmaComponents3.Label {
                        text: i18n("Traffic:")
                        color: Kirigami.Theme.disabledTextColor
                        font.pointSize: Kirigami.Theme.smallFont.pointSize
                        visible: Boolean(root.itemData.modeText)
                    }
                    PlasmaComponents3.Label {
                        text: root.itemData.modeText || ""
                        font.pointSize: Kirigami.Theme.smallFont.pointSize
                        visible: Boolean(root.itemData.modeText)
                    }
                }

                RowLayout {
                    Layout.fillWidth: true
                    visible: root.isVpn
                    spacing: Kirigami.Units.smallSpacing

                    PlasmaComponents3.Label {
                        text: i18n("Diagnostics")
                        color: Kirigami.Theme.disabledTextColor
                        font.pointSize: Kirigami.Theme.smallFont.pointSize
                    }
                    PlasmaComponents3.ToolButton {
                        icon.name: "view-refresh"
                        display: PlasmaComponents3.AbstractButton.IconOnly
                        implicitHeight: Kirigami.Units.gridUnit
                        implicitWidth: Kirigami.Units.gridUnit
                        PlasmaComponents3.ToolTip { text: i18n("Reload diagnostics") }
                        onClicked: root.vpnDiagnosticsRequested(root.itemData.vpnId || "")
                    }
                    Item { Layout.fillWidth: true }
                }

                PlasmaComponents3.BusyIndicator {
                    Layout.alignment: Qt.AlignHCenter
                    running: root.itemData.vpnDiagnosticsStatus === "loading"
                    visible: running
                    implicitHeight: Kirigami.Units.iconSizes.small
                    implicitWidth: Kirigami.Units.iconSizes.small
                }

                PlasmaComponents3.Label {
                    Layout.fillWidth: true
                    visible: root.itemData.vpnDiagnosticsStatus !== "loading" && root.itemData.vpnDiagnosticsStatus !== "ready"
                    text: {
                             switch (root.itemData.vpnDiagnosticsStatus) {
                             case "empty": return i18n("No log entries for this profile.")
                             case "noOperation": return i18n("No VPN operation was confirmed in this session.")
                             case "absent": return i18n("The VPN operation or profile was not found.")
                             case "denied": return i18n("Access to VPN diagnostics was denied.")
                             case "unavailable": return i18n("VPN diagnostics are unavailable.")
                             default: return i18n("Events have not been loaded.")
                             }
                    }
                    color: Kirigami.Theme.disabledTextColor
                    font.pointSize: Kirigami.Theme.smallFont.pointSize
                    wrapMode: Text.WordWrap
                }

                Repeater {
                    model: root.itemData.vpnDiagnostics || []
                    delegate: RowLayout {
                        required property var modelData
                        Layout.fillWidth: true
                        spacing: Kirigami.Units.smallSpacing

                        PlasmaComponents3.Label {
                            text: Number(modelData.ts) > 0 ? new Date(Number(modelData.ts) / 1000).toLocaleTimeString() : ""
                            font.family: "monospace"
                            font.pointSize: Kirigami.Theme.smallFont.pointSize * 0.9
                            color: Kirigami.Theme.disabledTextColor
                        }
                        PlasmaComponents3.Label {
                            Layout.fillWidth: true
                            textFormat: Text.PlainText
                            text: "[" + (modelData.level || "") + "] " + (modelData.message || "")
                            font.family: "monospace"
                            font.pointSize: Kirigami.Theme.smallFont.pointSize * 0.9
                            wrapMode: Text.WrapAnywhere
                        }
                    }
                }

                RowLayout {
                    spacing: Kirigami.Units.smallSpacing

                    PlasmaComponents3.Button {
                        text: i18n("Edit…")
                        icon.name: "configure"
                        enabled: root.itemData.vpnCanEdit === true
                        font.pointSize: Kirigami.Theme.smallFont.pointSize * 0.9
                        onClicked: root.vpnEditRequested(root.itemData.vpnId || "")
                    }
                    PlasmaComponents3.Button {
                        text: root.isConnected ? i18n("Disconnect") : i18n("Connect")
                        icon.name: root.isConnected ? "network-disconnect-symbolic" : "network-connect-symbolic"
                        enabled: Boolean(root.itemData.vpnId && root.itemData.vpnCanToggle)
                        font.pointSize: Kirigami.Theme.smallFont.pointSize * 0.9
                        onClicked: {
                            if (root.isConnected) {
                                root.disconnectRequested("vpn", root.itemData.vpnId);
                            } else {
                                root.connectRequested("vpn", root.itemData.vpnId, "");
                            }
                        }                    }
                }
            }
        }
    }
}
