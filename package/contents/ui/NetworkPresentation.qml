import QtQml

QtObject {
    property var snapshot: ({})
    property var scanResults: []
    property string disconnectedText: qsTr("Disconnected")
    property string connectingText: qsTr("Connecting")
    property string availableText: qsTr("Available")
    property string hiddenNetworkText: qsTr("Hidden Network")

    readonly property var links: snapshot.links || []
    readonly property var wifi: snapshot.wifi || ({})
    readonly property var activeLink: snapshot.online
        ? links.find(link => link.name === snapshot.active_link && isConnected(link)) || null
        : null
    readonly property string activeName: activeLink
        ? (activeLink.type === "wlan" ? wifiDetails(activeLink).ssid : "") || activeLink.name
        : ""
    readonly property string activeIcon: activeLink ? linkIcon(activeLink) : "network-offline"
    readonly property string activeIp: activeLink ? (activeLink.ipv4 || [])[0] || "" : ""
    readonly property string activeGateway: activeLink ? activeLink.gateway || "" : ""

    function isConnected(link) {
        return Boolean(link && link.state === "Connected")
    }

    function canRenew(link) {
        return isConnected(link) && link.type !== "wlan"
            && link.provider_id !== "org.freedesktop.NetworkManager"
    }

    function canEnterNewPassword(row) {
        return Boolean(row?.type === "wifi" && !row.isConnected && row.scanSsid && row.known
            && row.security && row.security !== "open" && row.security !== "none")
    }

    function wifiDetails(link) {
        const summary = wifi.connected && wifi.connected.interface === link.name ? wifi.connected : {};
        return {
            ssid: link.ssid || summary.ssid || "",
            security: link.security || summary.security || "",
            signal: link.signal ?? summary.signal ?? 0
        }
    }

    function linkIcon(link) {
        if (link.type === "wireguard" || link.type === "vpn") return "network-vpn";
        if (link.type !== "wlan") return "network-wired-activated";
        const signal = wifiDetails(link).signal;
        if (signal >= 80) return "network-wireless-connected-100";
        if (signal >= 60) return "network-wireless-connected-75";
        if (signal >= 40) return "network-wireless-connected-50";
        return "network-wireless-connected-25";
    }

    function scanIcon(signal) {
        if (signal >= 80) return "network-wireless-signal-excellent";
        if (signal >= 60) return "network-wireless-signal-good";
        if (signal >= 40) return "network-wireless-signal-ok";
        if (signal >= 20) return "network-wireless-signal-weak";
        return "network-wireless-signal-none";
    }

    function wifiRow(key, iface, title, ssid, icon, status, security, signal, known) {
        return {
            key: key,
            type: "wifi",
            iface: iface,
            scanSsid: ssid,
            name: iface,
            title: title,
            icon: icon,
            statusText: status,
            isConnected: false,
            canRenew: false,
            ip: "",
            gateway: "",
            dns: [],
            mac: "",
            mtu: 1500,
            rx_speed: 0,
            tx_speed: 0,
            security: security,
            signal: signal,
            known: known
        };
    }

    readonly property var disconnectedWifiRows: links
        .filter(link => link.type === "wlan" && !isConnected(link))
        .map(link => wifiRow("conn_" + link.name, link.name, link.name, "",
            "network-wireless-offline", link.state === "Connecting" ? connectingText : disconnectedText,
            "", 0, false))

    readonly property var availableWifiRows: {
        if (!wifi.available) return [];
        const connected = new Set(links.filter(link => link.type === "wlan" && isConnected(link))
            .map(link => JSON.stringify([link.name, wifiDetails(link).ssid])));
        const rows = [];
        for (const network of scanResults) {
            const iface = network.interface || "";
            const ssid = network.ssid || "";
            const key = JSON.stringify([iface, ssid]);
            if (connected.has(key)) continue;
            connected.add(key);
            const signal = network.signal ?? 0;
            rows.push(wifiRow("wifi_" + key, iface, ssid || hiddenNetworkText, ssid,
                scanIcon(signal), availableText, network.security || "open", signal, Boolean(network.known)));
        }
        return rows;
    }
}
