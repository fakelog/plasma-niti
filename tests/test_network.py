"""M2 contract fixtures. No bus, provider process or network is used."""
import sys
import unittest
from pathlib import Path
from unittest.mock import ANY, Mock, call

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "package/contents/scripts"))
import dbus
from niti.network import (DEVICE, IWD, NETD, NETWORK, NM, PROPS, STATION,
                          Network, NetworkError, Providers, ScanWatch)

ON, OFF = dbus.Boolean(True), dbus.Boolean(False)
# Documented readiness of one networkd link: configured + routable address.
READY = {"AdministrativeState": "configured", "OperationalState": "routable",
         "AddressState": "routable"}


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
                     "AddressState": "off"}
        self.nm = {"Interface": "wlan0", "Managed": False, "DeviceType": 2, "State": 30}
        self.config = False
        self.writes = []
        self.now = 0
        # Link/owner changes applied one per advance(), oldest first.
        self.steps = [{"AddressState": "off"}, dict(READY)]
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
            return [(2, "wlan0", "/link")]
        if (service, method) == (IWD, "GetManagedObjects"):
            if self.discovery_fails:
                raise dbus.DBusException("discovery failed")
            if self.device is None:
                return {}
            return {"/sta": {DEVICE: self.device, STATION: self.station()},
                    "/net": {NETWORK: {"Device": "/sta", "Type": "psk",
                                       "Name": "Lab", "KnownNetwork": "/known"}}}
        if (interface, method) == (IWD + ".Daemon", "GetInfo"):
            return {"NetworkConfigurationEnabled": self.config}
        if (interface, method) == (PROPS, "GetAll"):
            return {"/link": self.link, "/sta": self.station(), "/nm": self.nm}[path]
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

    def test_scan_associate_and_observe_ip_readiness_after_reconnect(self):
        self.assertEqual(self.net.scan(None)["networks"], [
            dict(ssid="Lab", known=True, security="psk", connected=False, signal=80,
                 interface="wlan0")])
        self.assertTrue(self.net.connect("wlan0", "Lab", None)["success"])
        self.assertEqual(self.net.status()["links"][0]["state"], "Connected")
        self.assertTrue(self.net.disconnect("wlan0")["success"])
        status = self.net.status()
        self.assertFalse(status["online"])
        self.assertEqual(status["links"][0]["state"], "Disconnected")
        self.assertEqual(status["links"][0]["ipv4"], [])
        self.api.steps = [{"AddressState": "off"}, dict(READY)]
        self.assertTrue(self.net.connect("wlan0", "Lab", None)["success"])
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

    def test_missing_address_state_is_not_a_departure(self):
        self.api.link.update(AdministrativeState="configured", OperationalState="routable")
        self.api.link.pop("AddressState")
        self.api.steps = [dict(READY)]
        with self.assertRaisesRegex(NetworkError, "ip_configuration_timeout"):
            self.net.connect("wlan0", "Lab", None)

    def test_scan_without_documented_scanning_property(self):
        self.api.scanning_absent = True
        with self.assertRaisesRegex(NetworkError, "scan_unconfirmed"):
            self.net.scan("wlan0")
        self.assertFalse(self.api.writes)
        self.assertEqual(self.api.watch.handlers, [])
        self.assertTrue(self.api.watch.closed)

    def test_association_alone_does_not_confirm_ip_readiness(self):
        self.api.steps = [{"AddressState": "off"}]
        with self.assertRaisesRegex(NetworkError, "ip_configuration_timeout"):
            self.net.connect(None, "Lab", None)
        self.assertEqual(self.net.status()["links"][0]["state"], "Connecting")
        self.assertFalse(self.net.status()["online"])

    def test_stale_routable_address_is_not_confirmation(self):
        # Reconnect while networkd still reports the previous lease as routable.
        self.api.link.update(READY)
        self.api.hold = True
        self.api.steps = []
        with self.assertRaisesRegex(NetworkError, "ip_configuration_timeout"):
            self.net.connect("wlan0", "Lab", None)
        self.assertEqual([w[-1] for w in self.api.writes], ["Connect"])
        self.legacy.run_cmd.assert_not_called()

    def test_administrative_change_alone_is_not_confirmation(self):
        self.api.link.update(READY)
        self.api.hold = True
        self.api.steps = [{"AdministrativeState": "configuring", "OperationalState": "carrier"},
                          dict(READY)]
        with self.assertRaisesRegex(NetworkError, "ip_configuration_timeout"):
            self.net.connect("wlan0", "Lab", None)

    def test_reconnect_needs_address_readiness_of_this_association(self):
        self.assertTrue(self.net.connect("wlan0", "Lab", None)["success"])
        self.assertTrue(self.net.disconnect("wlan0")["success"])
        # The previous address is still routable, so it proves nothing yet.
        self.assertEqual(self.net.status()["links"][0]["state"], "Disconnected")
        self.api.steps = [{"AddressState": "off"}, dict(READY)]
        self.assertTrue(self.net.connect("wlan0", "Lab", None)["success"])
        self.assertEqual([w[-1] for w in self.api.writes], ["Connect", "Disconnect", "Connect"])

    def test_ip_is_ready_at_first_sample_after_association(self):
        original = self.api.call
        self.api.steps = []

        def call(name, path, interface, method, *args, **kwargs):
            result = original(name, path, interface, method, *args, **kwargs)
            if method == "Connect":
                self.api.link.update(READY)
            return result

        self.api.call = call
        self.assertTrue(self.net.connect("wlan0", "Lab", None)["success"])
        self.assertEqual(self.api.now, 0)

    def test_address_without_routable_state_is_not_readiness(self):
        self.api.steps = [{"AdministrativeState": "configured", "OperationalState": "routable",
                           "AddressState": "degraded"}]
        with self.assertRaisesRegex(NetworkError, "ip_configuration_timeout"):
            self.net.connect("wlan0", "Lab", None)
        self.assertEqual(self.net.status()["links"][0]["state"], "Connecting")

    def test_ip_configuration_failure(self):
        self.api.steps = [{"AdministrativeState": "failed"}]
        with self.assertRaisesRegex(NetworkError, "ip_configuration_failed"):
            self.net.connect(None, "Lab", None)
        self.assertFalse(self.net.status()["online"])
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
        self.net.connect("wlan0", "Lab", None)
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

    def test_absent_station_and_unknown_device_are_safe(self):
        for action in (lambda: self.net.scan("wrong"), lambda: self.net.link_action("up", "wrong")):
            with self.assertRaises(NetworkError):
                action()
        self.assertFalse(self.api.writes)
        self.assertFalse(self.legacy.mock_calls)

