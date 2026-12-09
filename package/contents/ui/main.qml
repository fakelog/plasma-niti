import QtQuick
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import org.kde.plasma.core as PlasmaCore
import org.kde.plasma.plasmoid
import org.kde.plasma.plasma5support as Plasma5Support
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

    property var backendData: ({
        online: false,
        active_link: "",
        systemd_networkd: { active: false, operational_state: "unknown" },
        links: [],
        wifi: { available: false, interfaces: [] }
    })
    property var trafficStats: ({})

    readonly property var activeLinkObj: {
        const links = backendData.links || [];
        for (let i = 0; i < links.length; i++) {
            if (links[i].name === backendData.active_link) {
                return links[i];
            }
        }
        return null;
    }

    readonly property string activeDisplayName: {
        if (activeLinkObj) {
            if (activeLinkObj.type === "wlan") {
                if (activeLinkObj.ssid) return activeLinkObj.ssid;
                const connWifi = backendData.wifi && backendData.wifi.connected;
                if (connWifi && connWifi.ssid && (!connWifi.interface || connWifi.interface === activeLinkObj.name)) {
                    return connWifi.ssid;
                }
            }
            return activeLinkObj.name;
        }
        return backendData.active_link || i18n("Network");
    }

    readonly property string calculatedIcon: {
        if (!backendData.online) {
            return "network-offline";
        }
        if (activeLinkObj && activeLinkObj.type === "wlan") {
            const wifi = backendData.wifi;
            const sig = (activeLinkObj.signal && activeLinkObj.signal > 0)
                ? activeLinkObj.signal
                : ((wifi && wifi.connected && wifi.connected.signal > 0) ? wifi.connected.signal : 60);
            if (sig >= 80) return "network-wireless-connected-100";
            if (sig >= 60) return "network-wireless-connected-75";
            if (sig >= 40) return "network-wireless-connected-50";
            return "network-wireless-connected-25";
        } else if (activeLinkObj && (activeLinkObj.type === "wireguard" || activeLinkObj.type === "vpn")) {
            return "network-vpn";
        } else {
            return "network-wired-activated";
        }
    }

    Plasmoid.icon: calculatedIcon

    toolTipMainText: backendData.online ? i18n("%1 Connected", activeDisplayName) : i18n("No network connection")
    toolTipSubText: {
        const parts = [];
        if (!backendData.online) {
            parts.push(i18n("systemd-networkd is running, but there is no internet access."));
        } else {
            const links = backendData.links || [];
            for (let i = 0; i < links.length; i++) {
                if (links[i].name === backendData.active_link) {
                    if (links[i].ipv4 && links[i].ipv4.length > 0) {
                        parts.push(i18n("IP: %1", links[i].ipv4[0]));
                    }
                    if (links[i].gateway) {
                        parts.push(i18n("Gateway: %1", links[i].gateway));
                    }
                    break;
                }
            }
        }
        if (root.vpnInstalled || root.vpnStatusError.length > 0) {
            parts.push(root.vpnTooltip);
        }
        return parts.join("\n");
    }

    property var wifiNetworks: []
    property bool isScanningWifi: false
    property string actionMessage: ""
    property bool actionIsError: false

    readonly property var wifiInfo: root.backendData.wifi || ({})
    readonly property bool wifiHardwarePresent: Boolean(root.wifiInfo.available) || Boolean(root.wifiInfo.interfaces && root.wifiInfo.interfaces.length > 0)
    readonly property bool wifiRadioOn: Boolean(root.wifiInfo.available)
    readonly property var vpnTooltip: {
        if (root.vpnStatusError.length > 0) {
            return root.vpnStatusError;
        }
        if (!root.vpnInstalled) {
            return i18n("strongSwan is not installed");
        }
        const count = root.vpnEstablishedCount;
        if (count === 0) {
            return i18n("No VPN tunnel");
        }
        return i18np("VPN: %1 tunnel", "VPN: %1 tunnels", count);
    }

    property var vpnStatus: ({ service: {}, profiles: [], sas: [] })
    property var vpnCertificates: ({ personal: [], ca: [] })
    property var vpnDiagnosticsEntries: []
    property string vpnDiagnosticsProfileId: ""
    property bool vpnDiagnosticsLoading: false
    property bool vpnLoading: false
    property string vpnStatusError: ""
    property string vpnLastError: ""
    property string vpnLastErrorProfileId: ""
    property string vpnPendingProfileId: ""

    readonly property var vpnService: root.vpnStatus.service || ({})
    readonly property var vpnProfiles: root.vpnStatus.profiles || []
    readonly property var vpnSas: root.vpnStatus.sas || []
    readonly property bool vpnInstalled: root.vpnService.installed === true
    readonly property bool vpnServiceActive: root.vpnService.active === true
    readonly property string vpnServiceError: root.vpnService.error || ""
    readonly property int vpnEstablishedCount: {
        let count = 0;
        const sas = root.vpnSas;
        for (let i = 0; i < sas.length; i++) {
            if (sas[i] && sas[i].state === "ESTABLISHED") {
                count += 1;
            }
        }
        return count;
    }

    // Replies are matched against this counter; user data never selects a handler.
    property int requestCounter: 0
    property var pendingRequests: ({})

    Timer {
        id: scanWatchdog
        interval: 30000
        repeat: false
        onTriggered: {
            if (!root.isScanningWifi) {
                return;
            }
            root.isScanningWifi = false;
            root.showBanner(i18n("The Wi-Fi scan did not finish. Try again."), true);
        }
    }

    Timer {
        id: vpnPollTimer
        interval: 30000
        running: root.isPlasmoidExpanded
        repeat: true
        triggeredOnStart: true
        onTriggered: root.refreshVpnStatus()
    }

    readonly property string backendScriptPath: {
        const u = Qt.resolvedUrl("../scripts/backend.py").toString();
        return u.replace(/^file:\/\//, "");
    }

    // Command runner DataSource
    Plasma5Support.DataSource {
        id: execSource
        engine: "executable"
        connectedSources: []

        onNewData: (sourceName, data) => root.handleReply(sourceName, data)
    }

    readonly property bool isPlasmoidExpanded: root.expanded || (typeof Plasmoid !== "undefined" && Plasmoid.expanded)

    Connections {
        target: (typeof Plasmoid !== "undefined") ? Plasmoid : null
        function onExpandedChanged() {
            if (Plasmoid.expanded) {
                root.refreshStatus();
                root.refreshVpnStatus();
            }
        }
    }

    onExpandedChanged: () => {
        if (root.expanded) {
            root.refreshStatus();
            root.refreshVpnStatus();
        }
    }

    Timer {
        id: pollTimer
        interval: root.isPlasmoidExpanded ? 1500 : 8000
        running: true
        repeat: true
        triggeredOnStart: true
        onTriggered: root.refreshStatus()
    }

    Timer {
        id: refreshDelayTimer
        interval: 1200
        running: false
        repeat: false
        onTriggered: root.refreshStatus()
    }

    function showBanner(msg, isErr) {
        root.actionMessage = msg;
        root.actionIsError = isErr;
    }

    function shellQuote(value) {
        return "'" + String(value).replace(/'/g, "'\\''") + "'";
    }

    function base64Utf8(value) {
        const bytes = [];
        const text = String(value);
        for (let i = 0; i < text.length; i++) {
            let cp = text.charCodeAt(i);
            if (cp >= 0xD800 && cp <= 0xDBFF && i + 1 < text.length) {
                const low = text.charCodeAt(i + 1);
                if (low >= 0xDC00 && low <= 0xDFFF) {
                    cp = 0x10000 + ((cp - 0xD800) << 10) + (low - 0xDC00);
                    i++;
                }
            }
            if (cp < 0x80) {
                bytes.push(cp);
            } else if (cp < 0x800) {
                bytes.push(0xC0 | (cp >> 6), 0x80 | (cp & 0x3F));
            } else if (cp < 0x10000) {
                bytes.push(0xE0 | (cp >> 12), 0x80 | ((cp >> 6) & 0x3F), 0x80 | (cp & 0x3F));
            } else {
                bytes.push(0xF0 | (cp >> 18), 0x80 | ((cp >> 12) & 0x3F), 0x80 | ((cp >> 6) & 0x3F), 0x80 | (cp & 0x3F));
            }
        }
        const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let out = "";
        for (let i = 0; i < bytes.length; i += 3) {
            const b0 = bytes[i];
            const b1 = i + 1 < bytes.length ? bytes[i + 1] : 0;
            const b2 = i + 2 < bytes.length ? bytes[i + 2] : 0;
            out += alphabet.charAt(b0 >> 2);
            out += alphabet.charAt(((b0 & 0x03) << 4) | (b1 >> 4));
            out += i + 1 < bytes.length ? alphabet.charAt(((b1 & 0x0F) << 2) | (b2 >> 6)) : "=";
            out += i + 2 < bytes.length ? alphabet.charAt(b2 & 0x3F) : "=";
        }
        return out;
    }

    // The executable engine runs the string through `/bin/sh -c`, so the whole
    // string is visible in that shell's argv while the shell lives. The
    // assignment prefix is therefore safe only with `exec`, which replaces the
    // shell with the backend: the secret then reaches the child through its
    // environment alone. A pipeline or an `&&` would keep the shell alive and
    // publish the secret, so the stdin body is fed with a here-document
    // instead. JSON.stringify emits a single line, so the body can never
    // collide with the delimiter.
    function backendRequest(kind, args, secret, stdinBody) {
        root.requestCounter += 1;
        const tag = "niti-" + root.requestCounter;
        root.pendingRequests[tag] = { kind: kind, sentAt: Date.now() };
        root.prunePendingRequests();

        let command = ": " + tag + "; ";
        if (secret) {
            command += "NITI_SECRET_B64=" + shellQuote(base64Utf8(secret)) + " exec ";
            command += root.backendCommand(args);
        } else {
            command += root.backendCommand(args);
        }

        if (stdinBody !== undefined && stdinBody !== null) {
            const delimiter = "NITI_" + root.requestCounter + "_EOF";
            command += " <<'" + delimiter + "'\n" + stdinBody + "\n" + delimiter;
        }

        if (kind === "vpn_status") {
            vpnTimeoutTimer.restart();
        }
        execSource.connectSource(command);
    }

    function backendCommand(args) {
        let command = "python3 " + shellQuote(root.backendScriptPath);
        for (let i = 0; i < args.length; i++) {
            command += " " + shellQuote(args[i]);
        }
        return command;
    }

    function prunePendingRequests() {
        const now = Date.now();
        const keys = Object.keys(root.pendingRequests);
        for (let i = 0; i < keys.length; i++) {
            if (now - root.pendingRequests[keys[i]].sentAt > 180000) {
                delete root.pendingRequests[keys[i]];
            }
        }
    }

    function runBackendCmd(args) {
        root.backendRequest("generic", args);
    }

    function handleReply(sourceName, data) {
        execSource.disconnectSource(sourceName);

        // The tag is generated by this object and sits in a fixed prefix, so
        // neither the SSID nor any other user text can select a handler.
        const match = /^: niti-(\d+);/.exec(sourceName);
        const tag = match ? ("niti-" + match[1]) : "";
        const request = tag ? root.pendingRequests[tag] : undefined;
        if (tag) {
            delete root.pendingRequests[tag];
        }

        const exitCode = data["exit code"];
        const stdout = data["stdout"] || "";
        const stderr = data["stderr"] || "";
        const kind = request ? request.kind : "";

        if (kind === "status") {
            root.applyStatusPayload(stdout);
            return;
        }
        if (kind === "wifi_scan") {
            root.applyWifiScanPayload(stdout, stderr);
            return;
        }
        if (kind === "certs_list") {
            root.applyCertificatesPayload(stdout, stderr);
            return;
        }
        if (kind === "vpn_status") {
            root.applyVpnStatusPayload(stdout, stderr);
            return;
        }
        if (kind === "vpn_diagnostics") {
            root.applyVpnDiagnosticsPayload(stdout, stderr);
            return;
        }
        if (kind === "vpn_save" || kind === "vpn_delete" || kind === "vpn_connect" || kind === "vpn_disconnect") {
            root.applyVpnActionResult(kind, stdout, stderr, exitCode);
            return;
        }
        root.applyGenericResult(stdout, stderr, exitCode);
    }

    function parseJson(text) {
        try {
            return JSON.parse(text);
        } catch (e) {
            return null;
        }
    }

    function applyStatusPayload(stdout) {
        const parsed = root.parseJson(stdout);
        if (!parsed) {
            console.warn("plasma-niti JSON parse error");
            return;
        }
        const now = Date.now();
        const links = parsed.links || [];
        for (let i = 0; i < links.length; i++) {
            const l = links[i];
            const prev = root.trafficStats[l.name];
            if (prev && prev.timestamp && now > prev.timestamp && l.rx_bytes >= prev.rx_bytes && l.tx_bytes >= prev.tx_bytes) {
                const dt = (now - prev.timestamp) / 1000.0;
                if (dt > 0.4) {
                    l.rx_speed = Math.round((l.rx_bytes - prev.rx_bytes) / dt);
                    l.tx_speed = Math.round((l.tx_bytes - prev.tx_bytes) / dt);
                } else {
                    l.rx_speed = prev.rx_speed || 0;
                    l.tx_speed = prev.tx_speed || 0;
                }
            } else {
                l.rx_speed = 0;
                l.tx_speed = 0;
            }
            root.trafficStats[l.name] = {
                rx_bytes: l.rx_bytes,
                tx_bytes: l.tx_bytes,
                timestamp: now,
                rx_speed: l.rx_speed,
                tx_speed: l.tx_speed
            };
        }
        root.backendData = parsed;
    }

    function applyWifiScanPayload(stdout, stderr) {
        root.isScanningWifi = false;
        scanWatchdog.stop();
        const res = root.parseJson(stdout);
        if (res && res.success && res.networks) {
            root.wifiNetworks = res.networks;
            return;
        }
        if (res && res.error) {
            root.showBanner(i18n("Wi-Fi scan error: %1", res.error), true);
            return;
        }
        root.showBanner(stderr || i18n("Failed to parse Wi-Fi scan output"), true);
    }

    // The backend prints one JSON document per call, so the exit code only
    // matters when stdout is not JSON at all.
    function applyGenericResult(stdout, stderr, exitCode) {
        const res = root.parseJson(stdout);
        if (res) {
            if (res.success === true) {
                root.showBanner(res.message || res.output || i18n("Operation completed successfully"), false);
            } else if (res.success === false || res.error || res.detail) {
                root.showBanner(res.detail || res.error || stderr || i18n("Operation failed"), true);
            }
        } else if (exitCode === 0) {
            root.showBanner(stdout || i18n("Operation completed"), false);
        } else {
            root.showBanner(stderr || i18n("An error occurred"), true);
        }
        root.refreshStatus();
        refreshDelayTimer.restart();
    }

    function backendErrorMessage(res, stderr, exitCode) {
        if (res) {
            if (res.detail) {
                return res.detail;
            }
            if (res.error) {
                return root.errorCodeText(res.error);
            }
        }
        if (stderr) {
            return stderr;
        }
        return exitCode === 0 ? i18n("Operation failed") : i18n("An error occurred");
    }

    function errorCodeText(code) {
        switch (code) {
        case "auth_required":
            return i18n("Administrator authorisation was declined. Retry and authenticate.");
        case "not_installed":
            return i18n("strongSwan is not installed. Install the strongswan package first.");
        case "service_unavailable":
            return i18n("strongSwan is not running. Enable strongswan.service first.");
        case "invalid_arg":
            return i18n("The request is incomplete or invalid.");
        case "not_found":
            return i18n("The profile or certificate no longer exists.");
        default:
            return code;
        }
    }

    function refreshStatus() {
        root.backendRequest("status", ["status"]);
    }

    function scanWifi() {
        if (root.isScanningWifi) {
            return;
        }
        root.isScanningWifi = true;
        scanWatchdog.restart();
        root.backendRequest("wifi_scan", ["wifi_scan"]);
    }

    function connectWifi(ssid, password) {
        showBanner(i18n("Connecting to '%1'…", ssid), false);
        if (password) {
            root.backendRequest("wifi_connect", ["wifi_connect", ssid], password);
        } else {
            root.backendRequest("wifi_connect", ["wifi_connect", ssid]);
        }
    }

    function disconnectWifi(iface) {
        showBanner(i18n("Disconnecting Wi-Fi…"), false);
        root.backendRequest("wifi_disconnect", iface ? ["wifi_disconnect", iface] : ["wifi_disconnect"]);
    }

    function executeLinkAction(action, linkName) {
        showBanner(i18n("Applying %1 on %2…", action, linkName), false);
        root.backendRequest("link_action", ["link_action", action, linkName]);
    }

    function executeServiceAction(action) {
        showBanner(i18n("Running systemd-networkd %1…", action), false);
        root.backendRequest("service_action", ["service_action", action]);
    }

    function flushDns() {
        showBanner(i18n("Flushing DNS resolver cache…"), false);
        root.backendRequest("flush_dns", ["flush_dns"]);
    }

    function openSettings() {
        KCMUtils.KCMLauncher.openSystemSettings("kcm_networkmanagement");
        root.expanded = false;
    }

    // ---- VPN ----

    function refreshVpnStatus() {
        if (root.vpnLoading) {
            return;
        }
        root.vpnLoading = true;
        vpnTimeoutTimer.restart();
        root.backendRequest("vpn_status", ["vpn_status"]);
    }

    function refreshVpnCertificates() {
        root.backendRequest("certs_list", ["certs_list"]);
    }

    function applyVpnStatusPayload(stdout, stderr) {
        root.vpnLoading = false;
        const res = root.parseJson(stdout);
        if (!res) {
            root.vpnStatusError = stderr || i18n("Failed to parse the VPN status.");
            return;
        }
        if (res.ok === false) {
            root.vpnStatusError = root.backendErrorMessage(res, stderr, 1);
            root.vpnStatus = { service: root.vpnStatus.service || {}, profiles: root.vpnStatus.profiles || [], sas: root.vpnStatus.sas || [] };
            return;
        }
        root.vpnStatusError = "";
        root.vpnStatus = {
            service: res.service || {},
            profiles: res.profiles || [],
            sas: res.sas || []
        };
    }

    function applyCertificatesPayload(stdout, stderr) {
        const res = root.parseJson(stdout);
        if (!res || res.ok === false) {
            root.showBanner(root.backendErrorMessage(res, stderr, 1), true);
            return;
        }
        root.vpnCertificates = {
            personal: res.personal || [],
            ca: res.ca || []
        };
    }

    function applyVpnDiagnosticsPayload(stdout, stderr) {
        root.vpnDiagnosticsLoading = false;
        const res = root.parseJson(stdout);
        if (!res || res.ok === false) {
            root.vpnDiagnosticsEntries = [];
            root.showBanner(root.backendErrorMessage(res, stderr, 1), true);
            return;
        }
        root.vpnDiagnosticsEntries = res.entries || [];
    }

    function applyVpnActionResult(kind, stdout, stderr, exitCode) {
        const res = root.parseJson(stdout);
        const ok = Boolean(res && res.ok === true);
        const pendingId = root.vpnPendingProfileId;
        if (kind === "vpn_connect" || kind === "vpn_disconnect") {
            root.vpnPendingProfileId = "";
        }
        if (!ok) {
            root.vpnLastError = root.backendErrorMessage(res, stderr, exitCode);
            root.vpnLastErrorProfileId = (kind === "vpn_connect" || kind === "vpn_disconnect") ? pendingId : "";
            root.showBanner(root.vpnLastError, true);
            root.refreshVpnStatus();
            return;
        }
        if (kind === "vpn_save") {
            root.vpnLastError = "";
            root.vpnLastErrorProfileId = "";
            root.showBanner(i18n("VPN profile saved."), false);
            root.refreshVpnStatus();
        } else if (kind === "vpn_delete") {
            root.vpnLastError = "";
            root.vpnLastErrorProfileId = "";
            root.showBanner(i18n("VPN profile deleted."), false);
            root.refreshVpnStatus();
        } else if (kind === "vpn_connect") {
            root.vpnLastError = "";
            root.showBanner(i18n("VPN connection initiated."), false);
            vpnSettleTimer.restart();
        } else if (kind === "vpn_disconnect") {
            root.vpnLastError = "";
            root.vpnLastErrorProfileId = "";
            root.showBanner(i18n("VPN disconnected."), false);
            root.refreshVpnStatus();
        }
    }

    function showVpnError(profileId, message) {
        root.vpnLastErrorProfileId = profileId || "";
        root.vpnLastError = message;
        root.showBanner(message, true);
    }

    function clearVpnError() {
        root.vpnLastError = "";
        root.vpnLastErrorProfileId = "";
    }

    function saveVpnProfile(profile, secret) {
        if (!profile.name || !String(profile.name).trim()) {
            root.showBanner(i18n("A profile name is required."), true);
            return false;
        }
        if (!profile.gateway || !String(profile.gateway).trim()) {
            root.showBanner(i18n("A gateway address is required."), true);
            return false;
        }
        if (!profile.server_id || !String(profile.server_id).trim()) {
            root.showBanner(i18n("Server identity is required: without it the server certificate is not verified."), true);
            return false;
        }
        if (!profile.ca_id) {
            root.showBanner(i18n("A CA certificate is required: without it the server authenticity is not verified."), true);
            return false;
        }
        if (!profile.cert_id) {
            root.showBanner(i18n("A client certificate is required for the selected authentication mode."), true);
            return false;
        }
        if (profile.mode === "split" && (!profile.remote_ts || profile.remote_ts.length === 0)) {
            root.showBanner(i18n("Split tunnel requires at least one subnet."), true);
            return false;
        }
        root.clearVpnError();
        root.backendRequest("vpn_save", ["vpn_save"], secret, JSON.stringify(profile));
        return true;
    }

    function deleteVpnProfile(id) {
        root.backendRequest("vpn_delete", ["vpn_delete", id]);
    }

    function connectVpn(id, name) {
        root.vpnPendingProfileId = id;
        root.vpnLastError = "";
        root.vpnLastErrorProfileId = id;
        root.showBanner(i18n("Connecting to '%1'…", name || id), false);
        root.backendRequest("vpn_connect", ["vpn_connect", id]);
    }

    function disconnectVpn(id, name) {
        root.vpnPendingProfileId = id;
        root.vpnLastError = "";
        root.vpnLastErrorProfileId = "";
        root.showBanner(i18n("Disconnecting '%1'…", name || id), false);
        root.backendRequest("vpn_disconnect", ["vpn_disconnect", id]);
    }

    function loadVpnDiagnostics(id) {
        root.vpnDiagnosticsEntries = [];
        root.vpnDiagnosticsLoading = true;
        root.vpnDiagnosticsProfileId = id;
        root.backendRequest("vpn_diagnostics", ["vpn_diagnostics", id]);
    }

    function vpnSaFor(profileId) {
        const sas = root.vpnSas;
        for (let i = 0; i < sas.length; i++) {
            const sa = sas[i];
            if (sa && (sa.id === profileId || sa.ike === "niti-" + profileId)) {
                return sa;
            }
        }
        return null;
    }

    function vpnProfileById(id) {
        const profiles = root.vpnProfiles;
        for (let i = 0; i < profiles.length; i++) {
            if (profiles[i] && profiles[i].id === id) {
                return profiles[i];
            }
        }
        return null;
    }

    Timer {
        id: vpnTimeoutTimer
        interval: 35000
        repeat: false
        onTriggered: {
            root.vpnLoading = false;
            root.vpnDiagnosticsLoading = false;
            root.vpnStatusError = i18n("The VPN backend did not answer.");
        }
    }

    Timer {
        id: vpnSettleTimer
        interval: 2000
        repeat: false
        onTriggered: root.refreshVpnStatus()
    }

    Component.onCompleted: {
        Plasmoid.status = PlasmaCore.Types.ActiveStatus;
        refreshStatus();
    }
}
