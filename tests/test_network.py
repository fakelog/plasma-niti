"""M2 contract fixtures. No real bus, provider or network is used."""
import io
import json
import secrets
import subprocess
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import ANY, Mock, call, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "package/contents/scripts"))
import backend
import dbus
from niti.network import (DEVICE, DHCPV4_CLIENT, IWD, NETD, NETWORK, NM, PROPS, STATION,
                          Network, NetworkError, Providers, ScanWatch)

ON, OFF = dbus.Boolean(True), dbus.Boolean(False)
# Documented readiness of one networkd link: configured + routable address.
READY = {"AdministrativeState": "configured", "OperationalState": "routable",
         "AddressState": "routable", "IPv4AddressState": "routable"}
BOUND = {**READY, "DhcpState": "bound"}


class Match:
    def __init__(self, bus, handler):
        self.bus, self.handler = bus, handler

    def remove(self):
        for index, (_, handler, _) in enumerate(self.bus.handlers):
            if handler is self.handler:
                del self.bus.handlers[index]
                return


class WatchBus:
    """The private connection a scan watch registers its matches on."""

    def __init__(self):
        self.handlers = []
        self.closed = False

    def add_signal_receiver(self, handler, member, interface, **kwargs):
        self.handlers.append((member, handler, kwargs))
        return Match(self, handler)

    def emit(self, member, *args):
        for name, handler, _ in list(self.handlers):
            if name == member:
                handler(*args)

    def close(self):
        self.closed = True


class Fixture(Providers):
    """Injected provider surface: no bus, no process, no network."""

    def __init__(self):
        self.bus = self
        self.owners = {IWD: ":1.11", NM: ":1.12", NETD: ":1.13"}
        self.watch = WatchBus()
        self.device = {"Name": "wlan0", "Powered": True}
        self.station_props = {"State": "disconnected", "Scanning": OFF}
        self.link = {"AdministrativeState": "configured", "OperationalState": "no-carrier",
                     "AddressState": "off", "IPv4AddressState": "off"}
        self.link_path = "/link"
        self.dhcp_state = "stopped"
        self.nm = {"Interface": "wlan0", "Managed": False, "DeviceType": 2, "State": 30}
        self.config = False
        self.writes = []
        self.now = 0
        # Link/owner changes applied one per advance(), oldest first.
        self.steps = [{"DhcpState": "requesting"}, dict(BOUND)]
        # The scan of this fixture never finishes.
        self.scan_silent = False
        # Scanning=false is reported before the scan is seen running.
        self.off_first = False
        # Connect leaves the link as it is (the previous address survives).
        self.hold = False
        # The station carries no documented Scanning property at all.
        self.scanning_absent = False
        # iwd answers discovery with an error while still owning its name.
        self.discovery_fails = False

    def watch_bus(self):
        return self.watch

    def service(self, name):
        """The fixture answers the service whose current unique owner is used."""
        for service, unique in self.owners.items():
            if name == unique:
                return service
        raise AssertionError(name)

    def unique(self, service):
        return self.owners[service]

    def name_has_owner(self, name):
        return name in (IWD, NM, NETD)

    def get_name_owner(self, name):
        return self.owners[name]

    def call(self, name, path, interface, method, *args, **kwargs):
        service = self.service(name)
        if (service, method) == (NM, "GetDevices"):
            return ["/nm"]
        if (service, method) == (NETD, "ListLinks"):
            return [(2, "wlan0", self.link_path)]
        if (service, method) == (IWD, "GetManagedObjects"):
            if self.discovery_fails:
                raise dbus.DBusException("discovery failed")
            if self.device is None:
                return {}
            return {"/sta": {DEVICE: self.device, STATION: self.station()},
                    "/net": {NETWORK: {"Device": "/sta", "Type": "psk",
                                       "Name": "Lab", "KnownNetwork": "/known"}}}
        if (interface, method) == (IWD + ".Daemon", "GetInfo"):
            return {} if self.config is None else {"NetworkConfigurationEnabled": self.config}
        if (interface, method) == (PROPS, "GetAll"):
            return {self.link_path: dict(self.link), "/sta": self.station(), "/nm": self.nm}[path]
        if (service, interface, method) == (NETD, PROPS, "Get"):
            assert path == self.link_path and args == (DHCPV4_CLIENT, "State")
            if self.dhcp_state is None:
                raise dbus.DBusException(name="org.freedesktop.DBus.Error.UnknownInterface")
            return self.dhcp_state
        if (interface, method) == (STATION, "GetOrderedNetworks"):
            return [("/net", -6000)]
        self.writes.append((name, path, interface, method))
        if (path, interface, method) == ("/sta", STATION, "Scan"):
            # A whole scan may start and finish before Scan even returns.
            if self.off_first:
                self.watch.emit("PropertiesChanged", STATION, {"Scanning": OFF}, [])
            self.station_props["Scanning"] = ON
            self.watch.emit("PropertiesChanged", STATION, {"Scanning": ON}, [])
            if not self.scan_silent:
                self.station_props["Scanning"] = OFF
                self.watch.emit("PropertiesChanged", STATION, {"Scanning": OFF}, [])
        elif (path, interface, method) == ("/net", NETWORK, "Connect"):
            self.station_props.update(State="connected", ConnectedNetwork="/net")
            if not self.hold:
                self.link.update(AdministrativeState="configuring", OperationalState="carrier")
        elif (path, interface, method) == ("/sta", STATION, "Disconnect"):
            self.station_props.clear()
            self.station_props.update(State="disconnected", Scanning=OFF)
            # networkd still reports the previous address for a short time.
        else:
            raise AssertionError((name, path, interface, method))

    def station(self):
        props = dict(self.station_props)
        if self.scanning_absent:
            props.pop("Scanning")
        return props

    def advance(self, seconds):
        self.now += seconds
        if self.steps:
            entry = dict(self.steps.pop(0))
            if "Managed" in entry:
                self.nm["Managed"] = entry.pop("Managed")
            if "DhcpState" in entry:
                self.dhcp_state = entry.pop("DhcpState")
            if "LinkPath" in entry:
                self.link_path = entry.pop("LinkPath")
            self.link.update(entry)


class FakeDispatcher:
    """Records the bounded wait; the GLib loop itself needs the bus test."""

    def __init__(self):
        self.quit_calls = 0
        self.waits = []

    def run(self, seconds):
        self.waits.append(seconds)

    def quit(self):
        self.quit_calls += 1


class Contracts(unittest.TestCase):
    def setUp(self):
        self.api = Fixture()
        self.dispatcher = FakeDispatcher()
        self.legacy = Mock()
        self.legacy.netd_get_status.side_effect = lambda: {
            "links": [{"name": "wlan0", "ipv4": ["192.0.2.1/24"], "carrier": True}]}
        self.legacy.nm_get_status.return_value = {"links": [], "wifi": {"available": True}}
        self.legacy.get_iw_wifi_info.return_value = ("Lab", 80)
        dispatcher = self.dispatcher

        def watch(providers, path, owner):
            return ScanWatch(providers, path, owner, dispatcher)

        self.net = Network(self.api, self.legacy, lambda: self.api.now, self.api.advance, watch)

    def test_scan_associate_and_reconnect_without_proof_of_lease_origin(self):
        self.assertEqual(self.net.scan(None)["networks"], [
            dict(ssid="Lab", known=True, security="psk", connected=False, signal=80,
                 interface="wlan0")])
        with self.assertRaisesRegex(NetworkError, "^dhcp_unconfirmed$"):
            self.net.connect("wlan0", "Lab", None)
        self.assertEqual(self.net.status()["links"][0]["state"], "Connected")
        self.assertTrue(self.net.disconnect("wlan0")["success"])
        status = self.net.status()
        self.assertFalse(status["online"])
        self.assertEqual(status["active_link"], "")
        self.assertNotIn("connected", status["wifi"])
        self.assertEqual(status["links"][0]["state"], "Disconnected")
        self.assertEqual(status["links"][0]["ipv4"], [])
        self.api.steps = [{"AddressState": "off", "DhcpState": "requesting"}, dict(BOUND)]
        with self.assertRaisesRegex(NetworkError, "^dhcp_unconfirmed$"):
            self.net.connect("wlan0", "Lab", None)
        self.assertTrue(self.net.status()["online"])
        self.assertEqual([w[-1] for w in self.api.writes], ["Scan", "Connect", "Disconnect", "Connect"])
        # Every iwd mutation is addressed to the unique owner of the snapshot.
        self.assertEqual({w[0] for w in self.api.writes}, {self.api.unique(IWD)})
        self.legacy.run_cmd.assert_not_called()

    def test_scan_finishing_before_scan_returns(self):
        self.assertEqual(self.net.scan("wlan0")["networks"][0]["ssid"], "Lab")
        self.assertEqual(self.dispatcher.quit_calls, 1)
        # The match is gone once the scan completed.
        self.assertEqual(self.api.watch.handlers, [])
        self.assertTrue(self.api.watch.closed)

    def test_scan_ignores_false_before_it_starts(self):
        self.api.off_first = True
        self.assertEqual(self.net.scan("wlan0")["success"], True)
        self.assertEqual([w[-1] for w in self.api.writes], ["Scan"])

    def test_scan_timeout_does_not_reuse_a_false(self):
        self.api.off_first = True
        self.api.scan_silent = True
        with self.assertRaisesRegex(NetworkError, "scan_timeout"):
            self.net.scan("wlan0")
        self.assertEqual([w[-1] for w in self.api.writes], ["Scan"])
        self.assertEqual(self.api.watch.handlers, [])
        self.assertEqual(self.dispatcher.waits, [12])

    def test_scan_owner_release_is_owner_changed(self):
        self.api.scan_silent = True
        original = self.api.call

        def call(name, path, interface, method, *args, **kwargs):
            if method == "Scan":
                self.api.watch.emit("NameOwnerChanged", IWD, self.api.unique(IWD), "")
            return original(name, path, interface, method, *args, **kwargs)

        self.api.call = call
        with self.assertRaisesRegex(NetworkError, "owner_changed"):
            self.net.scan("wlan0")
        self.assertEqual(self.api.watch.handlers, [])

    def test_scan_owner_replaced_before_dispatch(self):
        # iwd restarts after the snapshot was taken, before the scan dispatch.
        original = self.api.snapshot

        def snapshot():
            view = original()
            self.api.owners[IWD] = ":1.99"
            return view

        self.api.snapshot = snapshot
        with self.assertRaisesRegex(NetworkError, "owner_changed"):
            self.net.scan("wlan0")
        self.assertEqual(self.api.writes, [])

    def test_iwd_discovery_failure_blocks_ownership(self):
        self.api.discovery_fails = True
        for request in (lambda: self.net.connect("wlan0", "Lab", None),
                        lambda: self.net.disconnect("wlan0"),
                        lambda: self.net.scan("wlan0")):
            with self.assertRaisesRegex(NetworkError, "owner_unknown"):
                request()
        self.assertEqual(self.api.writes, [])

    def test_missing_dhcp_baseline_does_not_prove_a_lease_is_new(self):
        self.api.dhcp_state = None
        self.api.steps = [dict(BOUND)]
        with self.assertRaisesRegex(NetworkError, "^dhcp_unconfirmed$"):
            self.net.connect("wlan0", "Lab", None)

    def test_scan_without_documented_scanning_property(self):
        self.api.scanning_absent = True
        with self.assertRaisesRegex(NetworkError, "scan_unconfirmed"):
            self.net.scan("wlan0")
        self.assertFalse(self.api.writes)
        self.assertEqual(self.api.watch.handlers, [])
        self.assertTrue(self.api.watch.closed)

    def test_association_alone_does_not_confirm_ip_readiness(self):
        self.api.steps = [{"DhcpState": "requesting"}]
        with self.assertRaisesRegex(NetworkError, "^ip_configuration_timeout$"):
            self.net.connect(None, "Lab", None)
        self.assertEqual(self.net.status()["links"][0]["state"], "Connecting")
        self.assertFalse(self.net.status()["online"])

    def test_stale_routable_address_is_not_confirmation(self):
        # Reconnect while networkd still reports the previous lease as routable.
        self.api.link.update(READY)
        self.api.dhcp_state = "bound"
        self.api.hold = True
        self.api.steps = []
        with self.assertRaisesRegex(NetworkError, "^dhcp_unconfirmed$"):
            self.net.connect("wlan0", "Lab", None)
        self.assertEqual([w[-1] for w in self.api.writes], ["Connect"])
        self.legacy.run_cmd.assert_not_called()

    def test_administrative_change_alone_is_not_confirmation(self):
        self.api.link.update(READY)
        self.api.steps = [{"AdministrativeState": "configuring", "OperationalState": "carrier"},
                          dict(READY)]
        with self.assertRaisesRegex(NetworkError, "^dhcp_unconfirmed$"):
            self.net.connect("wlan0", "Lab", None)

    def test_reconnect_needs_a_lease_of_this_association(self):
        self.api.station_props.update(State="connected", ConnectedNetwork="/net")
        self.api.link.update(READY)
        self.api.dhcp_state = "requesting"
        self.assertTrue(self.net.disconnect("wlan0")["success"])
        # The previous address is still routable, so it proves nothing yet.
        self.assertEqual(self.net.status()["links"][0]["state"], "Disconnected")
        self.api.steps = [dict(BOUND)]
        with self.assertRaisesRegex(NetworkError, "^dhcp_unconfirmed$"):
            self.net.connect("wlan0", "Lab", None)
        self.assertEqual([w[-1] for w in self.api.writes], ["Disconnect", "Connect"])

    def test_ip_is_ready_at_first_sample_after_association(self):
        original = self.api.call
        self.api.steps = []

        def call(name, path, interface, method, *args, **kwargs):
            result = original(name, path, interface, method, *args, **kwargs)
            if method == "Connect":
                self.api.link.update(READY)
                self.api.dhcp_state = "bound"
            return result

        self.api.call = call
        with self.assertRaisesRegex(NetworkError, "^dhcp_unconfirmed$"):
            self.net.connect("wlan0", "Lab", None)
        self.assertEqual(self.api.now, 0)

    def test_legacy_environment_cannot_trigger_wifi_or_keyring_access(self):
        with (patch.object(backend.os, "environ", {"NITI_SECRET_B64": "Zml4dHVyZQ=="}),
              patch("niti.network.Providers") as providers,
              patch.object(backend, "niti_secrets") as store):
            with self.assertRaisesRegex(NetworkError, "^invalid_arg$"):
                backend.network_request("wifi_connect", ["Lab", "wlan0", None].__getitem__)
            providers.assert_not_called()
            self.assertFalse(store.mock_calls)

    def test_wifi_reconnect_uses_the_existing_session_reference(self):
        with (patch.object(backend.os, "environ", {}),
              patch("niti.network.Providers", return_value=self.api),
              patch("niti.network.Network.connect", return_value={"success": True}) as connect,
              patch.object(backend, "niti_secrets") as store):
            store.available.return_value = True
            store.get.return_value = "fixture"
            result = backend.network_request("wifi_connect", ["Lab", "wlan0", None].__getitem__)
            self.assertTrue(result["success"])
            store.get.assert_called_once_with("wifi:Lab", "psk")
            connect.assert_called_once_with("wlan0", "Lab", "fixture")

    def test_secret_service_receives_the_entire_utf8_passphrase(self):
        secret = Mock()
        secret.Value.new.side_effect = lambda value, length, mime: value.encode("utf-8")[:length]
        marker = "я" + secrets.token_hex(12) + "界"
        with (patch.object(backend.niti_secrets, "_load", return_value=True),
              patch.object(backend.niti_secrets, "_secret", return_value=secret)):
            self.assertTrue(backend.niti_secrets.store("wifi:Lab", "psk", marker))
        self.assertEqual(secret.Item.create_sync.call_count, 1)
        self.assertTrue(secret.Item.create_sync.call_args.args[4] == marker.encode("utf-8"))

    def test_reentered_wifi_password_replaces_the_session_reference_only_after_success(self):
        saved = {}

        def remember(profile, key, value, label):
            saved[profile, key] = value

        with (patch.object(backend.os, "environ", {}),
              patch("niti.network.Providers", return_value=self.api),
              patch("niti.network.Network.connect", return_value={"success": True}) as connect,
              patch.object(backend, "niti_secrets") as store,
              patch.object(sys, "stdin", io.TextIOWrapper(io.BytesIO(b"fixture")))):
            store.available.return_value = True
            store.store.side_effect = remember
            store.get.side_effect = lambda profile, key: saved.get((profile, key))
            backend.network_request("wifi_connect", ["Lab", "wlan0", "--stdin"].__getitem__)
            store.get.assert_not_called()
            self.assertTrue(("wifi:Lab", "psk") in saved)
            backend.network_request("wifi_connect", ["Lab", "wlan0", None].__getitem__)
            self.assertTrue(connect.call_args.args == ("wlan0", "Lab", "fixture"))

    def test_unconfirmed_association_does_not_save_a_password_or_report_success(self):
        self.api.link.update(READY)
        marker = secrets.token_hex(16)
        run = subprocess.run
        probe = """
import sys
from pathlib import Path
data = sys.stdin.buffer.read()
value = data.rstrip(b'\\n')
assert value and data == value + b'\\n'
assert value not in Path('/proc/self/cmdline').read_bytes()
assert value not in Path('/proc/self/environ').read_bytes()
sys.stdout.buffer.write(value)
sys.stderr.buffer.write(value)
sys.exit(int(sys.argv[1]))
"""

        def associate(cmd, **kwargs):
            result = run([sys.executable, "-I", "-B", "-c", probe, str(status), *cmd], **kwargs)
            observed.append(cmd == ["iwctl", "station", "wlan0", "connect", "Lab"]
                            and result.returncode == status and result.stdout == result.stderr == marker)
            if result.returncode == 0:
                self.api.station_props.update(State="connected", ConnectedNetwork="/net")
                self.api.dhcp_state = "bound"
            return result

        for status, error in [(4, "association_failed"), (0, "dhcp_unconfirmed")]:
            observed = []
            output, diagnostics = io.StringIO(), io.StringIO()
            with (patch("niti.network.Providers", return_value=self.api),
                  patch.object(backend.subprocess, "run", associate),
                  patch.object(backend, "niti_secrets") as store,
                  patch.object(sys, "argv", ["backend.py", "wifi_connect", "Lab", "wlan0", "--stdin"]),
                  patch.object(sys, "stdin", io.TextIOWrapper(io.BytesIO(marker.encode()))),
                  redirect_stdout(output), redirect_stderr(diagnostics)):
                store.available.return_value = True
                backend.main()
            self.assertEqual(observed, [True])
            self.assertFalse(diagnostics.getvalue())
            self.assertTrue(json.loads(output.getvalue()) == {"success": False, "error": error})
            self.assertFalse(store.store.called)

    def test_address_without_routable_state_is_not_readiness(self):
        self.api.steps = [{"AdministrativeState": "configured", "OperationalState": "routable",
                           "AddressState": "degraded", "IPv4AddressState": "degraded",
                           "DhcpState": "bound"}]
        with self.assertRaisesRegex(NetworkError, "ip_configuration_timeout"):
            self.net.connect("wlan0", "Lab", None)
        self.assertEqual(self.net.status()["links"][0]["state"], "Connecting")

    def test_routable_ipv6_does_not_confirm_a_dhcpv4_address(self):
        self.api.steps = [dict(BOUND, IPv4AddressState="degraded")]
        with self.assertRaisesRegex(NetworkError, "ip_configuration_timeout"):
            self.net.connect(None, "Lab", None)

    def test_ip_configuration_failure(self):
        self.api.steps = [{"DhcpState": "requesting"}, {"AdministrativeState": "failed"}]
        with self.assertRaisesRegex(NetworkError, "ip_configuration_failed"):
            self.net.connect(None, "Lab", None)
        self.assertFalse(self.net.status()["online"])
        self.assertEqual(len(self.api.writes), 1)

    def test_no_dhcp_status_cannot_confirm_a_lease(self):
        self.api.dhcp_state = None
        self.api.steps = [dict(READY)]
        with self.assertRaisesRegex(NetworkError, "dhcp_status_unavailable"):
            self.net.connect(None, "Lab", None)

    def test_association_lost_while_reading_client_state(self):
        original = self.api.call

        def call(name, path, interface, method, *args, **kwargs):
            result = original(name, path, interface, method, *args, **kwargs)
            if args == (DHCPV4_CLIENT, "State"):
                self.api.station_props.update(State="disconnected")
                self.api.station_props.pop("ConnectedNetwork", None)
            return result

        self.api.call = call
        with self.assertRaisesRegex(NetworkError, "^association_lost$"):
            self.net.connect(None, "Lab", None)
        self.assertFalse(self.net.status()["online"])

    def test_old_lease_renewal_does_not_count_as_a_new_lease(self):
        self.api.dhcp_state = "bound"
        self.api.steps = [dict(READY, DhcpState="renewing"), dict(BOUND)]
        with self.assertRaisesRegex(NetworkError, "^dhcp_unconfirmed$"):
            self.net.connect(None, "Lab", None)

    def test_switching_associations_cannot_reuse_an_old_exchange(self):
        self.api.station_props.update(State="connected", ConnectedNetwork="/old")
        self.api.dhcp_state = "requesting"
        self.api.steps = [dict(BOUND)]
        with self.assertRaisesRegex(NetworkError, "^dhcp_unconfirmed$"):
            self.net.connect(None, "Lab", None)

    def test_restarted_exchange_does_not_identify_the_association(self):
        self.api.station_props.update(State="connected", ConnectedNetwork="/old")
        self.api.dhcp_state = "requesting"
        self.api.steps = [{"DhcpState": "initialization"}, {"DhcpState": "requesting"}, dict(BOUND)]
        with self.assertRaisesRegex(NetworkError, "^dhcp_unconfirmed$"):
            self.net.connect(None, "Lab", None)

    def test_opaque_client_state_is_not_a_documented_dhcp_rejection(self):
        self.api.steps = [dict(READY, DhcpState="failed")]
        with self.assertRaisesRegex(NetworkError, "^dhcp_unconfirmed$"):
            self.net.connect(None, "Lab", None)

    def test_networkd_replaced_the_link_during_dhcp(self):
        self.api.steps = [dict(BOUND, LinkPath="/new_link")]
        with self.assertRaisesRegex(NetworkError, "owner_changed"):
            self.net.connect(None, "Lab", None)
        self.assertEqual(len(self.api.writes), 1)

    def test_change_while_waiting_does_not_trigger_second_provider(self):
        self.api.steps = [{"Managed": True, "AdministrativeState": "unmanaged"}]
        with self.assertRaisesRegex(NetworkError, "owner_changed"):
            self.net.connect(None, "Lab", None)
        self.legacy.nm_wifi_connect.assert_not_called()

    def test_conflict_blocks_both_providers(self):
        self.api.nm["Managed"] = True
        for request in (lambda: self.net.connect(None, "Lab", None),
                        lambda: self.net.disconnect(None), lambda: self.net.scan(None),
                        lambda: self.net.link_action("renew", "wlan0"),
                        lambda: self.net.radio("off", "wlan0")):
            with self.assertRaisesRegex(NetworkError, "owner_conflict"):
                request()
        self.assertFalse(self.api.writes)
        self.assertFalse(self.legacy.mock_calls)

    def test_conflict_appearing_after_selection_blocks_dispatch(self):
        original = self.api.snapshot

        def snapshot():
            view = original()
            self.api.nm = dict(self.api.nm, Managed=True)
            return view

        self.api.snapshot = snapshot
        with self.assertRaisesRegex(NetworkError, "owner_conflict"):
            self.net.connect("wlan0", "Lab", None)
        self.assertFalse(self.api.writes)
        self.legacy.nm_wifi_connect.assert_not_called()

    def test_unknown_and_enabled_iwd_ip_block_networkd(self):
        for config in (None, True):
            self.api.config = config
            with self.assertRaisesRegex(NetworkError, "iwd_ip_"):
                self.net.connect(None, "Lab", None)
        self.assertEqual(self.api.writes, [])

    def test_nm_also_refuses_parallel_iwd_ip(self):
        self.api.nm["Managed"] = True
        self.api.link["AdministrativeState"] = "unmanaged"
        for config in (True, None):
            self.api.config = config
            with self.assertRaisesRegex(NetworkError, "iwd_ip_"):
                self.net.connect("wlan0", "Lab", None)
        self.assertFalse(self.api.writes)
        self.legacy.nm_wifi_connect.assert_not_called()

    def test_disconnect_link_does_not_reselect_provider(self):
        self.api.station_props.update(State="connected", ConnectedNetwork="/net")
        self.api.link.update(READY)
        self.net.link_action("disconnect", "wlan0")
        self.assertEqual(self.api.writes[-1], (self.api.unique(IWD), "/sta", STATION, "Disconnect"))
        self.legacy.nm_link_action.assert_not_called()
        self.assertFalse(self.net.status()["online"])

    def test_station_up_and_renew_stay_with_the_ip_owner(self):
        self.net.link_action("up", "wlan0")
        self.net.link_action("renew", "wlan0")
        self.assertEqual(self.legacy.netd_link_action.call_args_list,
                         [call("up", "wlan0", ANY), call("renew", "wlan0", ANY)])
        self.assertFalse(self.api.writes)
        with self.assertRaisesRegex(NetworkError, "select_wifi_network"):
            self.net.link_action("connect", "wlan0")
        self.assertFalse(self.api.writes)

    def test_nm_only_targets_requested_device(self):
        self.api.nm["Managed"] = True
        self.api.link["AdministrativeState"] = "unmanaged"
        self.net.connect("wlan0", "Lab", None)
        self.legacy.nm_wifi_connect.assert_called_once_with("Lab", None, "wlan0", ANY)
        self.net.disconnect("wlan0")
        self.legacy.nm_wifi_disconnect.assert_called_once_with("wlan0")
        self.assertFalse(self.api.writes)

    def test_ownership_is_per_interface(self):
        self.api.nm.update(Interface="eth0", Managed=True, DeviceType=1)
        self.net.link_action("renew", "wlan0")
        self.net.link_action("renew", "eth0")
        self.legacy.netd_link_action.assert_called_once_with("renew", "wlan0", ANY)
        self.legacy.nm_link_action.assert_called_once_with("renew", "eth0")

    def test_wrong_network_never_connects(self):
        with self.assertRaisesRegex(NetworkError, "network_not_found"):
            self.net.connect("wlan0", "other", None)
        self.assertFalse(self.api.writes)

    def test_radio_is_refused_without_exclusive_networkmanager(self):
        for request in (lambda: self.net.radio("off", "wlan0"), lambda: self.net.radio("on", None)):
            with self.assertRaisesRegex(NetworkError, "radio_unavailable"):
                request()
        self.assertFalse(self.api.writes)
        self.legacy.wifi_radio.assert_not_called()
        self.api.nm["Managed"] = True
        self.api.link["AdministrativeState"] = "unmanaged"
        self.net.radio("off", "wlan0")
        self.legacy.wifi_radio.assert_called_once_with("off", "NetworkManager")
        self.assertFalse(self.api.writes)

    def test_global_radio_refuses_networkd_wpa_adapter(self):
        self.api.nm.update(Interface="wlan1", Managed=True)
        self.api.device = None
        self.legacy.wpa_status.side_effect = lambda iface: {"wpa_state": "COMPLETED"} if iface == "wlan0" else {}
        with self.assertRaisesRegex(NetworkError, "owner_conflict"):
            self.net.radio("off", "wlan1")
        self.legacy.wifi_radio.assert_not_called()

    def test_global_radio_cannot_assume_an_unclassified_networkd_link_is_wired(self):
        self.api.nm.update(Interface="wlan1", Managed=True)
        self.api.device = None
        self.legacy.wpa_status.return_value = {}
        with self.assertRaisesRegex(NetworkError, "^owner_unknown$"):
            self.net.radio("off", "wlan1")
        self.legacy.wifi_radio.assert_not_called()

    def test_absent_station_and_unknown_device_are_safe(self):
        for action in (lambda: self.net.scan("wrong"), lambda: self.net.link_action("up", "wrong")):
            with self.assertRaises(NetworkError):
                action()
        self.assertFalse(self.api.writes)
        self.assertFalse(self.legacy.mock_calls)

