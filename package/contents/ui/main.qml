import QtQuick
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import org.kde.plasma.core as PlasmaCore
import org.kde.plasma.plasmoid
import org.niti.qml 1.0
import org.kde.kcmutils as KCMUtils

PlasmoidItem {
    id: root

    Plasmoid.status: PlasmaCore.Types.ActiveStatus
    Plasmoid.backgroundHints: PlasmaCore.Types.DefaultBackground

    compactRepresentation: CompactRepresentation {
        plasmoidItem: root
    }

    fullRepresentation: FullRepresentation {
        plasmoidItem: root
    }

    NitiClient {
        id: client
        onBannerChanged: {
            // The adapter emits a synchronous start banner, then the result or an invalidation.
            if (root.wifiConnectPending) {
                root.wifiConnectPending = false
                root.wifiConnectFinished(client.bannerIsError, client.bannerMessage)
            } else if (root.startingWifi) {
                root.wifiConnectPending = true
            }
        }
        onVpnSaveFinished: (ok, id) => {
            if (!ok) root.editorError = i18n("Could not save the VPN profile.")
            root.vpnSaveFinished(ok)
        }
    }
    VpnProfileJob { id: profileJob }
    NetworkPresentation {
        id: network
        snapshot: root.backendData
    }
    signal vpnSaveFinished(bool ok)
    signal wifiConnectFinished(bool failed, string message)
    property bool startingWifi: false
    property bool wifiConnectPending: false
    property bool clientStarted: false
    property string editorError: ""
    readonly property var backendData: client.backendData
    readonly property bool isOnline: network.activeLink !== null
    readonly property string calculatedIcon: network.activeIcon

    Plasmoid.icon: calculatedIcon

    toolTipMainText: isOnline ? i18n("%1 Connected", network.activeName) : i18n("No network connection")
    toolTipSubText: {
        const parts = [];
        if (statusError) parts.push(statusError);
        if (!isOnline) {
            if (!statusError) parts.push(i18n("No active network link."));
        } else {
            if (network.activeIp) parts.push(i18n("IP: %1", network.activeIp));
            if (network.activeGateway) parts.push(i18n("Gateway: %1", network.activeGateway));
        }
        if (root.vpnInstalled || root.vpnStatusError.length > 0) {
            parts.push(root.vpnTooltip);
        }
        return parts.join("\n");
    }

    readonly property var wifiNetworks: client.wifiNetworks
    readonly property bool isScanningWifi: client.isScanning
    readonly property string statusError: client.statusError
    readonly property string actionMessage: client.bannerMessage
    readonly property bool actionIsError: client.bannerIsError

    readonly property var wifiInfo: network.wifi
    readonly property bool wifiHardwarePresent: Boolean(root.wifiInfo.available) || Boolean(root.wifiInfo.interfaces && root.wifiInfo.interfaces.length > 0)
    readonly property bool wifiRadioOn: Boolean(root.wifiInfo.available)
    readonly property string expandedWifiInterface: clientStarted && expanded && wifiRadioOn ? wifiInfo.interface || "" : ""
    readonly property var vpnTooltip: {
        const parts = [];
        const count = root.vpnEstablishedCount;
        if (count > 0) {
            parts.push(i18np("VPN: %1 tunnel", "VPN: %1 tunnels", count));
        } else if (root.vpnInstalled && root.vpnStatesKnown) {
            parts.push(i18n("No VPN tunnel"));
        }
        if (!root.vpnStatesKnown && (root.vpnInstalled || root.vpnStatusError)) {
            parts.push(i18n("Managed VPN state unknown"));
        }
        if (root.vpnStatusError) parts.push(root.vpnStatusError);
        return parts.join("\n");
    }

    readonly property var vpnService: client.vpnService
    readonly property var vpnProfiles: client.vpnProfiles
    readonly property var vpnActions: client.vpnActions
    readonly property var vpnSas: client.vpnSas
    readonly property bool vpnStatesKnown: client.vpnStatesKnown
    readonly property bool vpnStatusLoaded: client.vpnStatusLoaded
    readonly property bool vpnBusy: client.vpnBusy
    readonly property bool vpnInstalled: vpnService.installed === true || vpnProfiles.length > 0
    readonly property string vpnServiceError: vpnService.error || ""
    readonly property var vpnCertificates: ({personal: client.personalCerts, ca: client.caCerts})
    readonly property var vpnDiagnosticsEntries: client.vpnDiagnostics
    readonly property string vpnDiagnosticsProfileId: String(client.diagnosticsProfile)
    readonly property string vpnDiagnosticsStatus: client.vpnDiagnosticsStatus
    readonly property string vpnStatusError: String(client.vpnError)
    readonly property string vpnPendingProfileId: String(client.pendingProfile)
    readonly property int vpnEstablishedCount: profileJob.establishedCount(vpnProfiles, vpnSas, vpnStatesKnown)

    function clearBanner() { client.clearBanner() }
    function refreshStatus() { client.refreshStatus() }
    function scanWifi() {
        if (!wifiConnectPending) client.scanWifi()
    }
    function connectWifi(ssid, password, iface) {
        if (wifiConnectPending || isScanningWifi) return
        startingWifi = true
        client.connectWifi(ssid, password, iface)
        startingWifi = false
    }
    function disconnectWifi(iface) { client.disconnectWifi(iface) }
    function executeLinkAction(action, linkName, binding) { client.executeLinkAction(action, linkName, binding || "") }
    function setRadio(on) { client.setRadio(on) }
    function flushDns() { client.flushDns() }
    function openSettings() {
        KCMUtils.KCMLauncher.openSystemSettings("kcm_networkmanagement")
        root.expanded = false
    }

    function refreshVpnStatus() { client.refreshVpn() }
    function refreshVpnCertificates() {
        editorError = ""
        client.refreshCertificates()
    }

    function saveVpnProfile(profile, secret) {
        const refusal = profileJob.refusal(profile, secret)
        editorError = refusal === "secret"
            ? i18n("This version cannot save a VPN password securely.")
            : refusal ? i18n("Check the required field: %1", refusal) : ""
        if (refusal) return
        client.saveVpnProfile(profile, "")
    }
    function deleteVpnProfile(id) { client.deleteVpnProfile(id) }
    function connectVpn(id) { client.connectVpn(id) }
    function disconnectVpn(id) { client.disconnectVpn(id) }
    function loadVpnDiagnostics(id) { client.loadVpnDiagnostics(id) }
    function vpnProfileById(id) { return profileJob.findProfile(vpnProfiles, id) }

    onExpandedChanged: {
        if (!clientStarted) return
        client.setMeterVisible(expanded)
        if (expanded) {
            client.refreshStatus()
            client.refreshVpn()
        }
    }
    onExpandedWifiInterfaceChanged: {
        if (expandedWifiInterface) scanWifi()
    }
    Component.onCompleted: {
        client.start()
        clientStarted = true
        client.setMeterVisible(expanded)
    }
}
