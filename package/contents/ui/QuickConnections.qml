import QtQuick
import QtQuick.Layouts
import QtQuick.Controls as QQC2
import org.kde.kirigami as Kirigami
import org.kde.plasma.components as PC3

PC3.ScrollView {
    id: quick

    required property var popup
    required property var presentation
    required property var jobs
    readonly property var applet: popup.plasmoidItem
    readonly property var current: presentation.activeLink
    readonly property var available: presentation.availableWifiRows
    readonly property var nearby: available.find(row => row.scanSsid) || null
    readonly property bool scanning: Boolean(applet?.isScanningWifi)
    readonly property bool pending: popup.wifiPending
    property bool choosing: false
    property bool editing: false
    property string selectedKey: ""
    property string selectedSecurity: ""
    readonly property var selected: selectedKey ? available.find(row =>
        row.key === selectedKey && row.security === selectedSecurity) || null : null
    property string failure: ""
    readonly property bool showingError: visible && selected !== null && failure.length > 0

    contentWidth: availableWidth
    clip: true
    PC3.ScrollBar.horizontal.policy: PC3.ScrollBar.AlwaysOff

    function reset() {
        password.text = ""
        reveal.checked = false
        editing = false
        failure = ""
        selectedKey = ""
        selectedSecurity = ""
        choosing = false
        contentItem.contentY = 0
    }

    function secured(row) {
        return row.security !== "open" && row.security !== "none"
    }

    function toggleNetworks() {
        if (choosing) {
            reset()
        } else {
            contentItem.contentY = 0
            choosing = true
        }
    }

    function askForPassword(key) {
        const row = available.find(item => item.key === key)
        if (!row?.scanSsid || !secured(row) || pending) return
        reset()
        choosing = true
        editing = true
        selectedSecurity = row.security
        selectedKey = key
        Qt.callLater(focusPassword)
    }

    function focusPassword() {
        if (selected && visible && !pending) password.forceActiveFocus()
    }

    function choose(key) {
        const row = available.find(item => item.key === key)
        if (!row?.scanSsid || pending || scanning) return
        if (secured(row) && !row.known) {
            askForPassword(key)
            return
        }
        selectedSecurity = row.security
        selectedKey = key
        applet.connectWifi(row.scanSsid, "", row.iface)
    }

    function submit() {
        if (!editing || !submitButton.enabled || !selected) return
        failure = ""
        reveal.checked = false
        applet.connectWifi(selected.scanSsid, password.text, selected.iface)
        password.text = ""
    }

    function wifiSubtitle(row) {
        if (!row.scanSsid) return row.iface
        const status = row.known ? i18n("Saved network")
            : secured(row) ? i18n("Password required") : i18n("Open network")
        const parts = []
        if (available.some(item => item.scanSsid === row.scanSsid && item.iface !== row.iface))
            parts.push(row.iface)
        if (choosing && secured(row)) parts.push(row.security.toUpperCase())
        parts.push(status)
        return parts.join(" · ")
    }

    onSelectedChanged: {
        if (!selected && selectedKey) reset()
    }

    Connections {
        target: quick.applet || null
        function onWifiConnectFinished(failed, message) {
            if (failed && quick.selected && quick.secured(quick.selected)) {
                quick.failure = message
                quick.choosing = true
                quick.editing = true
                Qt.callLater(quick.focusPassword)
            } else {
                quick.reset()
            }
        }
    }

    ColumnLayout {
        width: quick.availableWidth
        spacing: Kirigami.Units.largeSpacing

        ConnectionCard {
            title: quick.current ? quick.presentation.activeName : i18n("No network connection")
            subtitle: {
                if (quick.pending) return quick.selected
                    ? i18n("Connecting to %1…", quick.selected.title) : i18n("Connecting…")
                if (!quick.current) return quick.applet?.wifiHardwarePresent && !quick.applet.wifiRadioOn
                    ? i18n("Wi-Fi is off") : i18n("Disconnected")
                const kind = quick.current.type === "wlan" ? i18n("Wi-Fi")
                    : quick.current.type === "ether" ? i18n("Wired connection") : quick.current.type
                return i18n("%1 · Connected", kind)
            }
            iconName: quick.presentation.activeIcon
            connected: Boolean(quick.current)
            actionText: quick.choosing ? i18n("Collapse") : i18n("Switch")
            actionIcon: quick.choosing ? "arrow-up" : "arrow-down"
            busy: quick.pending
            onActivated: quick.toggleNetworks()
        }

        Repeater {
            model: quick.choosing ? [] : quick.popup.vpnProfiles.filter(profile => profile?.id)
            delegate: ConnectionCard {
                id: vpn
                required property var modelData
                readonly property string verb: connected ? "disconnect" : "connect"

                title: i18n("VPN · %1", modelData.name || modelData.id)
                subtitle: busy ? i18n("Applying changes…") : quick.jobs.stateText(quick.popup.vpnSas,
                    modelData, quick.popup.vpnStatesKnown, i18n("Connected"), i18n("Not connected"), i18n("State unknown"))
                iconName: "network-vpn"
                toggle: true
                connected: quick.jobs.stateFor(quick.popup.vpnSas, modelData, quick.popup.vpnStatesKnown)?.state === "ESTABLISHED"
                busy: quick.applet?.vpnPendingProfileId === modelData.id
                enabled: !quick.applet?.vpnBusy && quick.popup.canAct(modelData.id, verb)
                description: {
                    if (modelData.mode === "split")
                        return i18n("Split tunnel: configured for selected networks only.")
                    if (modelData.mode === "full")
                        return i18n("Full tunnel")
                    return ""
                }
                onActivated: {
                    if (!enabled || busy || !quick.popup.canAct(modelData.id, verb)) return
                    if (connected) quick.applet.disconnectVpn(modelData.id)
                    else quick.applet.connectVpn(modelData.id)
                }
            }
        }

        PC3.Label {
            Layout.fillWidth: true
            Layout.topMargin: Kirigami.Units.smallSpacing
            visible: !quick.selected && (quick.choosing || quick.nearby !== null)
            text: quick.choosing ? i18n("Available networks") : i18n("Another network nearby")
            font.bold: true
            wrapMode: Text.Wrap
        }

        Repeater {
            model: quick.selected ? 0 : quick.choosing ? quick.available.length : quick.nearby ? 1 : 0

            delegate: ConnectionCard {
                required property int index
                readonly property var row: quick.choosing ? quick.available[index] : quick.nearby
                title: row?.title || ""
                subtitle: row ? quick.wifiSubtitle(row) : ""
                iconName: row?.icon || "network-wireless"
                actionText: quick.choosing ? "" : i18n("Connect")
                actionIcon: quick.choosing && row?.scanSsid ? "go-next" : ""
                enabled: Boolean(row?.scanSsid) && !quick.pending && !quick.scanning
                onActivated: quick.choose(row.key)
            }
        }

        PC3.Label {
            visible: quick.choosing && !quick.available.length && !quick.scanning
            Layout.fillWidth: true
            wrapMode: Text.Wrap
            text: quick.applet?.wifiHardwarePresent && !quick.applet.wifiRadioOn
                ? i18n("Wi-Fi is off") : i18n("No available connections")
        }

        PC3.Button {
            visible: quick.choosing && Boolean(quick.applet?.wifiHardwarePresent) && !quick.applet.wifiRadioOn
            text: i18n("Enable Wi-Fi")
            icon.name: "network-wireless-on"
            enabled: !quick.pending
            onClicked: quick.applet.setRadio(true)
        }

        QQC2.Frame {
            visible: quick.editing
            Layout.fillWidth: true
            padding: Kirigami.Units.largeSpacing * 1.5
            contentItem: ColumnLayout {
                spacing: Kirigami.Units.largeSpacing
                Kirigami.Heading {
                    Layout.fillWidth: true
                    level: 3
                    textFormat: Text.PlainText
                    wrapMode: Text.Wrap
                    text: i18n("Connect to %1", quick.selected?.title || "")
                }
                PC3.Label {
                    text: i18n("Wi-Fi password")
                }
                RowLayout {
                    Layout.fillWidth: true
                    enabled: !quick.pending
                    PC3.TextField {
                        id: password
                        Layout.fillWidth: true
                        Accessible.name: i18n("Wi-Fi password")
                        echoMode: reveal.checked ? TextInput.Normal : TextInput.Password
                        passwordMaskDelay: 0
                        inputMethodHints: Qt.ImhSensitiveData | Qt.ImhNoPredictiveText | Qt.ImhNoAutoUppercase
                        onAccepted: quick.submit()
                    }
                    PC3.ToolButton {
                        id: reveal
                        checkable: true
                        text: checked ? i18n("Hide password") : i18n("Show password")
                        icon.name: checked ? "visibility" : "hint"
                        display: PC3.AbstractButton.IconOnly
                        PC3.ToolTip { text: reveal.text }
                    }
                }
                PC3.Label {
                    Layout.fillWidth: true
                    visible: text.length > 0
                    textFormat: Text.PlainText
                    text: {
                        if (quick.showingError)
                            return i18n("Could not connect. %1\nCheck the password or choose another network.", quick.failure)
                        if (quick.current?.type === "wlan" && quick.current.name === quick.selected?.iface)
                            return i18n("Switching networks will replace the connection to %1.", quick.presentation.activeName)
                        return ""
                    }
                    color: quick.showingError ? Kirigami.Theme.negativeTextColor : Kirigami.Theme.textColor
                    wrapMode: Text.Wrap
                }
                RowLayout {
                    Layout.fillWidth: true
                    PC3.Button {
                        text: i18n("Cancel")
                        enabled: !quick.pending
                        onClicked: quick.reset()
                    }
                    Item { Layout.fillWidth: true }
                    PC3.Button {
                        id: submitButton
                        text: quick.showingError ? i18n("Retry") : i18n("Connect")
                        enabled: !quick.pending && !quick.scanning && password.text.length > 0
                        highlighted: true
                        onClicked: quick.submit()
                    }
                }
            }
        }

        RowLayout {
            visible: !quick.selected
            Layout.fillWidth: true
            PC3.ToolButton {
                text: quick.choosing ? i18n("Back to connections") : i18n("All Wi-Fi networks")
                icon.name: quick.choosing ? "go-previous" : "go-next"
                onClicked: quick.toggleNetworks()
            }
            Item { Layout.fillWidth: true }
            PC3.BusyIndicator {
                running: quick.scanning
                visible: running
                implicitWidth: Kirigami.Units.iconSizes.smallMedium
                implicitHeight: implicitWidth
            }
            PC3.ToolButton {
                visible: quick.choosing && !quick.scanning
                enabled: Boolean(quick.applet?.wifiRadioOn) && !quick.pending
                text: i18n("Scan for networks")
                icon.name: "view-refresh"
                display: PC3.AbstractButton.IconOnly
                onClicked: quick.applet.scanWifi()
            }
        }
    }
}
