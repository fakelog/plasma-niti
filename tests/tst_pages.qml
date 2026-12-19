import QtQuick
import QtTest
import org.niti.qml 1.0
import "../package/contents/ui" as Presentation

TestCase {
    name: "PagePresentation"

    Presentation.NetworkPresentation {
        id: network
        disconnectedText: "Disconnected"
        connectingText: "Connecting"
    }

    Presentation.VpnProfileJob {
        id: vpn
    }

    function wifiSnapshot(state, radioOn) {
        return {
            online: true,
            active_link: "wlan0",
            wifi: {
                available: radioOn,
                interface: "wlan0",
                connected: { interface: "wlan0", ssid: "Fixture Network", signal: 70 }
            },
            links: [{
                name: "wlan0",
                type: "wlan",
                state: state,
                connected: true,
                carrier: true,
                signal: 0,
                security: "psk",
                mac: "02:00:00:00:00:01",
                mtu: 1432,
                rx_speed: 4096,
                tx_speed: 1024,
                ipv4: ["192.0.2.10/24"],
                gateway: "192.0.2.1",
                dns: ["192.0.2.53"]
            }]
        }
    }

    function init() {
        network.snapshot = {};
        network.scanResults = [];
    }

    function test_load_data() {
        return [{tag: "kcm", path: "../kcm/ui/main.qml"},
                {tag: "applet", path: "../package/contents/ui/main.qml"}]
    }
    function test_load(row) {
        const page = Qt.createComponent(Qt.resolvedUrl(row.path))
        verify(page.status === Component.Ready, page.errorString())
    }

    function test_disconnected_wifi_remains_visible_without_scan_results() {
        network.snapshot = wifiSnapshot("Connected", true);
        compare(network.activeName, "Fixture Network");
        compare(network.activeIp, "192.0.2.10/24");
        compare(network.activeIcon, "network-wireless-connected-25");
        compare(network.disconnectedWifiRows.length, 0);

        network.snapshot = wifiSnapshot("Disconnected", true);
        compare(network.availableWifiRows.length, 0);
        compare(network.disconnectedWifiRows.length, 1);
        const row = network.disconnectedWifiRows[0];
        compare(row.title, "wlan0");
        compare(row.statusText, "Disconnected");
        compare(row.isConnected, false);
        compare(row.ip, "");
        compare(row.gateway, "");
        compare(row.dns.length, 0);
        compare(row.mac, "");
        compare(row.security, "");
        compare(row.rx_speed, 0);
        compare(row.tx_speed, 0);
        compare(row.scanSsid, "");
        compare(network.activeIcon, "network-offline");
        compare(network.activeName, "");
        compare(network.activeIp, "");
        compare(network.activeGateway, "");
        compare(row.mtu, 0, "Disconnected Wi-Fi must clear the previous MTU without inventing a default");

        network.snapshot = wifiSnapshot("Connecting", true);
        compare(network.disconnectedWifiRows[0].statusText, "Connecting");
        compare(network.activeIp, "");
    }

    function test_scans_keep_same_ssid_on_other_interfaces_and_zero_signal() {
        network.snapshot = wifiSnapshot("Connected", true);
        network.scanResults = [
            { interface: "wlan0", ssid: "Fixture Network", signal: 70 },
            { interface: "wlan1", ssid: "Fixture Network", signal: 0 }
        ];
        compare(network.availableWifiRows.length, 1);
        const row = network.availableWifiRows[0];
        compare(row.iface, "wlan1");
        compare(row.scanSsid, "Fixture Network");
        compare(row.signal, 0);
        compare(row.icon, "network-wireless-signal-none");

        network.snapshot = wifiSnapshot("Disconnected", true);
        compare(network.availableWifiRows.length, 2);
        network.snapshot = wifiSnapshot("Disconnected", false);
        compare(network.availableWifiRows.length, 0);
        compare(network.disconnectedWifiRows[0].statusText, "Disconnected");
    }

    function test_renew_not_offered_on_networkmanager_link() {
        verify(!network.canRenew({
            type: "ether", state: "Connected", provider_id: "org.freedesktop.NetworkManager"
        }));
        verify(network.canRenew({
            type: "ether", state: "Connected", provider_id: "org.freedesktop.network1"
        }));
    }

    function test_unknown_vpn_state_does_not_display_stale_connection() {
        const office = { id: "office", legacy: false };
        const sas = [{ id: "office", state: "ESTABLISHED" }];
        compare(vpn.stateText(sas, office, true, "Connected", "Not connected", "State unknown"), "Connected");
        compare(vpn.stateText(sas, office, false, "Connected", "Not connected", "State unknown"), "State unknown");
        compare(vpn.stateFor(sas, office, false), null);
        compare(vpn.stateText([], office, true, "Connected", "Not connected", "State unknown"), "Not connected");
    }

    function test_profile_actions_are_specific_to_the_selected_id() {
        const actions = { "": ["save"], office: ["disconnect"], branch: ["connect", "delete"] };
        verify(vpn.canAct(actions, "", "save"));
        verify(vpn.canAct(actions, "office", "disconnect"));
        verify(!vpn.canAct(actions, "office", "connect"));
        verify(!vpn.canAct(actions, "office", "save"));
        verify(vpn.canAct(actions, "branch", "delete"));
        verify(!vpn.canAct(actions, "missing", "delete"));
        verify(!vpn.canAct(undefined, "office", "disconnect"));
    }

    function test_editor_requirements_do_not_describe_unavailable_actions() {
        const editor = {
            profileIdentity: {id: "office"}, profileMissing: false,
            missingName: false, missingGateway: false, missingServerId: false,
            missingCa: false, missingCert: false, missingSubnets: false
        };
        const available = {office: ["save"]};
        verify(vpn.editorSaveState(editor, available).canSave);
        for (const actions of [{office: ["delete"]}, {office: []}]) {
            const state = vpn.editorSaveState(editor, actions);
            verify(!state.canSave);
            verify(!state.showRequirements);
        }
        editor.missingCa = true;
        const incomplete = vpn.editorSaveState(editor, available);
        verify(!incomplete.canSave);
        verify(incomplete.showRequirements);
    }

    function test_legacy_state_and_actions_survive_managed_state_failure() {
        const managed = { id: "office", legacy: false };
        const legacy = { id: "branch", legacy: true };
        const idleLegacy = { id: "remote", legacy: true };
        const profiles = [managed, legacy, idleLegacy];
        const sas = [
            { id: "office", state: "ESTABLISHED" },
            { id: "branch", state: "ESTABLISHED" },
            { id: "not-in-catalog", state: "ESTABLISHED" }
        ];
        compare(vpn.stateText(sas, legacy, false, "Connected", "Not connected", "State unknown"), "Connected");
        compare(vpn.stateText(sas, idleLegacy, false, "Connected", "Not connected", "State unknown"), "Not connected");
        compare(vpn.stateKnown(legacy, false), true);
        compare(vpn.stateKnown(idleLegacy, false), true);
        compare(vpn.stateKnown(managed, false), false);
        compare(vpn.establishedCount(profiles, sas, false), 1);
        compare(vpn.establishedCount(profiles, sas, true), 2);
    }

    function test_known_protected_wifi_can_connect_with_new_password() {
        network.snapshot = wifiSnapshot("Disconnected", true);
        network.scanResults = [
            { interface: "wlan0", ssid: "Known protected", known: true, security: "psk" },
            { interface: "wlan0", ssid: "New protected", known: false, security: "psk" },
            { interface: "wlan0", ssid: "Known open", known: true, security: "open" }
        ];
        const passwordOptions = network.availableWifiRows.filter(row => network.canEnterNewPassword(row));
        compare(passwordOptions.map(row => row.title), ["Known protected"]);
        compare(network.canEnterNewPassword(network.disconnectedWifiRows[0]), false);
    }

    function test_profile_selection_and_editor_identity_follow_profile_id() {
        const office = { id: "office", enabled: false, eap_id: "fixture-identity" };
        const branch = { id: "branch", enabled: true };
        const edit = vpn.editorIdentity(vpn.findProfile([branch, office], "office"));
        compare(edit.id, "office");
        compare(edit.enabled, false);
        compare(edit.eap_id, "fixture-identity");
        compare(vpn.findProfile([branch], edit.id), null);
        const create = vpn.editorIdentity(null);
        compare(create.id, "");
        compare(create.enabled, true);
        compare(create.eap_id, "");
    }
}
