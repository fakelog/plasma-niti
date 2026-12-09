import QtQuick
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import org.kde.plasma.components as PlasmaComponents3
import org.kde.plasma.extras as PlasmaExtras

RowLayout {
    id: root

    property alias searchText: searchField.text
    property bool wifiAvailable: false
    property bool wifiEnabled: true
    property bool vpnAvailable: false

    signal refreshRequested()
    signal flushDnsRequested()
    signal configureRequested()
    signal addVpnRequested()

    // The applet owns the only backend runner (main.qml), so the request goes
    // through it; the reply lands in the existing banner/error path and the
    // next status poll reports the radio state back.
    function requestRadio(enable) {
        if (typeof plasmoidItem === "undefined" || !plasmoidItem || !plasmoidItem.runBackendCmd) {
            return;
        }
        plasmoidItem.runBackendCmd(["wifi_radio", enable ? "on" : "off"]);
    }

    spacing: Kirigami.Units.smallSpacing

    // No snap-back and no fake position: a click only asks the backend for the
    // change, the switch immediately returns to the reported state, and it
    // moves once the radio actually reports the new one.
    PlasmaComponents3.Switch {
        id: wifiSwitch
        visible: root.wifiAvailable
        checked: root.wifiEnabled
        text: i18n("Wi-Fi radio")
        display: PlasmaComponents3.AbstractButton.IconOnly
        icon.name: root.wifiEnabled ? "network-wireless-on" : "network-wireless-off"
        onClicked: {
            const wantEnabled = !root.wifiEnabled;
            wifiSwitch.checked = Qt.binding(function () { return root.wifiEnabled; });
            root.requestRadio(wantEnabled);
        }
        PlasmaComponents3.ToolTip {
            text: i18n("Wi-Fi radio is %1", root.wifiEnabled ? i18n("on") : i18n("off"))
        }
    }

    // Search Field (matches plasma-nm)
    PlasmaExtras.SearchField {
        id: searchField
        Layout.fillWidth: true
        placeholderText: i18n("Search…")
    }

    // Scan / Refresh Button
    PlasmaComponents3.ToolButton {
        icon.name: "view-refresh"
        display: PlasmaComponents3.AbstractButton.IconOnly
        PlasmaComponents3.ToolTip { text: i18n("Scan for networks") }
        onClicked: root.refreshRequested()
    }

    // New IKEv2/IPsec profile (strongSwan, independent of NetworkManager)
    PlasmaComponents3.ToolButton {
        visible: root.vpnAvailable
        icon.name: "list-add"
        display: PlasmaComponents3.AbstractButton.IconOnly
        PlasmaComponents3.ToolTip { text: i18n("Add VPN profile…") }
        onClicked: root.addVpnRequested()
    }

    // Flush DNS Resolver Cache
    PlasmaComponents3.ToolButton {
        icon.name: "edit-clear-history"
        display: PlasmaComponents3.AbstractButton.IconOnly
        PlasmaComponents3.ToolTip { text: i18n("Flush DNS Cache") }
        onClicked: root.flushDnsRequested()
    }

    // Configure network connections button (matches native plasma-nm)
    PlasmaComponents3.ToolButton {
        id: openEditorButton
        icon.name: "configure"
        display: PlasmaComponents3.AbstractButton.IconOnly
        PlasmaComponents3.ToolTip { text: i18n("Configure network connections…") }
        onClicked: root.configureRequested()
    }
}
