"""Transitional network adapter. Ownership is per link, never per installed tool."""
import time

import dbus

NM = "org.freedesktop.NetworkManager"
NETD = "org.freedesktop.network1"
IWD = "net.connman.iwd"
PROPS = "org.freedesktop.DBus.Properties"
DEVICE = IWD + ".Device"
STATION = IWD + ".Station"
NETWORK = IWD + ".Network"
NM_PATH = "/org/freedesktop/NetworkManager"
NETD_PATH = "/org/freedesktop/network1"
SCAN_TIMEOUT = 12
DHCPV4_CLIENT = NETD + ".DHCPv4Client"


class NetworkError(Exception):
    """Only fixed, non-sensitive error codes cross the JSON boundary."""


class ScanWatch:
    """Completion of one iwd scan, from documented PropertiesChanged events.

    iwd only schedules a scan: `Station.Scanning` turns true when the scan
    starts and false when it ends. The match is registered, and the baseline
    read from the pinned unique owner, before the scan is requested — a scan
    that starts and ends while the request is still in flight is not missed.
    Nothing is inferred from a `Scanning=false` that arrived before the scan
    was ever seen running. Signals are dispatched by a GLib loop bound to the
    watch connection itself, never to a process-wide default.
    """

    def __init__(self, providers, path, owner, dispatcher=None):
        self.providers = providers
        self.owner = owner
        self.path = path
        self.finished = False
        self.lost = False
        self.matches = []
        self.bus = None
        if providers.bus.get_name_owner(IWD) != owner:
            raise NetworkError("owner_changed")
        self.dispatcher = dispatcher if dispatcher is not None else GlibDispatcher()
        self.bus = providers.watch_bus()
        self.matches = [
            self.bus.add_signal_receiver(self._changed, "PropertiesChanged", PROPS,
                                         bus_name=self.owner, path=path),
            self.bus.add_signal_receiver(self._released, "NameOwnerChanged",
                                         "org.freedesktop.DBus", arg0=IWD),
        ]
        raw = providers.properties(self.owner, path, STATION).get("Scanning")
        if not isinstance(raw, (dbus.Boolean, bool)):
            self.close()
            raise NetworkError("scan_unconfirmed")
        self.running = bool(raw)

    def _changed(self, interface, changed, invalidated):
        value = changed.get("Scanning")
        if interface != STATION or not isinstance(value, (dbus.Boolean, bool)):
            return
        if value:
            self.running = True
        elif self.running:
            self.finished = True
            self.dispatcher.quit()

    def _released(self, name, before, after):
        if before:
            self.lost = True
            self.dispatcher.quit()

    def wait(self, seconds):
        if self.finished or self.lost or seconds <= 0:
            return self.finished
        self.dispatcher.run(seconds)
        return self.finished

    def close(self):
        for match in self.matches:
            match.remove()
        self.matches = []
        if self.bus is not None and self.bus is not self.providers.bus:
            self.bus.close()


class GlibDispatcher:
    """The dbus-python GLib main loop, bounded by one deadline."""

    def __init__(self):
        import gi
        gi.require_version("GLib", "2.0")
        from gi.repository import GLib

        self.GLib = GLib
        self.loop = GLib.MainLoop()
        self.source = None

    def _expire(self):
        self.source = None
        self.loop.quit()
        return False

    def run(self, seconds):
        self.source = self.GLib.timeout_add(max(1, int(seconds * 1000)), self._expire)
        self.loop.run()
        if self.source is not None:
            self.GLib.source_remove(self.source)
            self.source = None

    def quit(self):
        self.loop.quit()


class Providers:
    def __init__(self, bus=None):
        if bus is None:
            bus = dbus.SystemBus()
        self.bus = bus

    def watch_bus(self):
        """A separate connection whose signals our own GLib loop dispatches.

        dbus-python binds the dispatching loop when the connection is created,
        so the loop is passed at construction of this private connection instead
        of being installed process-wide.
        """
        from dbus.mainloop.glib import DBusGMainLoop
        return dbus.SystemBus(private=True, mainloop=DBusGMainLoop())

    def call(self, name, path, interface, method, *args, timeout=5):
        obj = self.bus.get_object(name, path, introspect=False)
        return obj.get_dbus_method(method, interface)(*args, timeout=timeout)

    def properties(self, name, path, interface):
        return self.call(name, path, PROPS, "GetAll", interface)

    def dhcpv4_state(self, view, iface):
        try:
            state = self.call(view.owners[NETD], view.netd_paths[iface], PROPS,
                              "Get", DHCPV4_CLIENT, "State")
        except dbus.DBusException as err:
            if err.get_dbus_name() not in ("org.freedesktop.DBus.Error.UnknownInterface",
                                          "org.freedesktop.DBus.Error.UnknownProperty"):
                raise
            return None
        return state if isinstance(state, str) else None

    def snapshot(self):
        # Do not activate a stopped manager while looking for the owner.
        nm, netd, netd_paths, devices = {}, {}, {}, {}
        owners, iwd_unknown = {}, False
        if self.bus.name_has_owner(NM):
            owner = self.bus.get_name_owner(NM)
            owners[NM] = owner
            for path in self.call(owner, NM_PATH, NM, "GetDevices"):
                props = self.properties(owner, path, NM + ".Device")
                nm[str(props["Interface"])] = props
        if self.bus.name_has_owner(NETD):
            owner = self.bus.get_name_owner(NETD)
            owners[NETD] = owner
            for _, iface, path in self.call(owner, NETD_PATH, NETD + ".Manager", "ListLinks"):
                netd_paths[str(iface)] = path
                netd[str(iface)] = self.properties(owner, path, NETD + ".Link")
        config = None
        objects = {}
        if self.bus.name_has_owner(IWD):
            owner = self.bus.get_name_owner(IWD)
            owners[IWD] = owner
            try:
                objects = self.call(owner, "/", "org.freedesktop.DBus.ObjectManager",
                                    "GetManagedObjects")
            except dbus.DBusException:
                # Discovery failed: iwd may own a device we cannot see, so no
                # ownership decision from this snapshot is safe to act on.
                objects, iwd_unknown = {}, True
            for path, interfaces in objects.items():
                if DEVICE in interfaces:
                    devices[str(interfaces[DEVICE]["Name"])] = path
            try:
                info = self.call(owner, "/net/connman/iwd", IWD + ".Daemon", "GetInfo")
                if isinstance(info.get("NetworkConfigurationEnabled"), (dbus.Boolean, bool)):
                    config = bool(info["NetworkConfigurationEnabled"])
            except dbus.DBusException:
                # GetInfo is experimental. Unknown is not permission to write.
                pass
            if self.bus.get_name_owner(IWD) != owner:
                iwd_unknown = True
        return Snapshot(nm, netd, netd_paths, devices, objects, config, owners, iwd_unknown)


class Snapshot:
    def __init__(self, nm, netd, netd_paths, devices, objects, config, owners, unknown=False):
        self.nm, self.netd = nm, netd
        self.netd_paths = netd_paths
        self.devices, self.objects, self.config = devices, objects, config
        self.owners, self.unknown = owners, unknown

    def iwd_owner(self):
        return self.owners.get(IWD, "")

    def owner(self, iface):
        if self.unknown:
            raise NetworkError("owner_unknown")
        nm = self.nm.get(iface, {})
        admin = self.netd.get(iface, {}).get("AdministrativeState", "unmanaged")
        if iface in self.nm and "Managed" not in nm:
            raise NetworkError("owner_unknown")
        if iface in self.netd and "AdministrativeState" not in self.netd[iface]:
            raise NetworkError("owner_unknown")
        if nm.get("Managed"):
            if admin != "unmanaged":
                raise NetworkError("owner_conflict")
            if iface in self.devices and self.config is not False:
                raise NetworkError("iwd_ip_conflict" if self.config else "iwd_ip_unknown")
            return NM
        if admin not in ("configured", "configuring", "failed"):
            raise NetworkError("owner_unknown")
        if iface in self.devices and self.config is not False:
            raise NetworkError("iwd_ip_conflict" if self.config else "iwd_ip_unknown")
        return NETD

    def station(self, iface):
        path = self.devices.get(iface)
        if not path or STATION not in self.objects[path]:
            raise NetworkError("station_unavailable")
        return path, self.objects[path][STATION]

    def ready(self, iface):
        """networkd IP readiness of the link, from documented properties only."""
        props = self.netd[iface]
        return (props.get("AdministrativeState") == "configured"
                and props.get("OperationalState") == "routable"
                and props.get("AddressState") == "routable")

    def wifi_ifaces(self):
        return sorted(set(self.devices) | {
            name for name, dev in self.nm.items() if dev.get("DeviceType") == 2
        })

    def wifi_target(self, iface):
        choices = self.wifi_ifaces()
        if iface:
            if iface not in choices:
                raise NetworkError("station_unavailable")
            return iface
        if len(choices) != 1:
            raise NetworkError("select_wifi_interface" if choices else "station_unavailable")
        return choices[0]

    def state(self, iface, owner):
        if owner == NM:
            state = self.nm[iface].get("State")
            if state == 100:
                return "Connected"
            return "Connecting" if state in range(40, 100) else "Disconnected"
        props = self.netd[iface]
        if props.get("AdministrativeState") == "failed":
            return "Disconnected"
        if iface in self.devices:
            station = self.objects.get(self.devices[iface], {}).get(STATION, {})
            # A leftover routable address must not outlive the association.
            if station.get("State") != "connected" or not station.get("ConnectedNetwork"):
                return "Connecting" if station.get("State") in ("connecting", "roaming") else "Disconnected"
        if self.ready(iface):
            return "Connected"
        if iface in self.devices or props.get("AdministrativeState") == "configuring":
            return "Connecting"
        return "Disconnected"


class Network:
    def __init__(self, providers, legacy, clock=time.monotonic, sleep=time.sleep,
                 watch=ScanWatch):
        self.providers, self.legacy = providers, legacy
        self.clock, self.sleep = clock, sleep
        self.watch = watch

    def status(self):
        view = self.providers.snapshot()
        # Keep the existing detail readers for traffic, IP addresses and DNS.
        by_name = {}
        if view.netd:
            by_name.update((l["name"], l) for l in self.legacy.netd_get_status()["links"])
        nm_status = self.legacy.nm_get_status() if view.nm else {}
        for link in nm_status.get("links", []):
            if view.nm.get(link["name"], {}).get("Managed"):
                by_name[link["name"]] = link
        links = []
        wpa = []
        for iface in sorted(set(view.nm) | set(view.netd) | set(view.devices)):
            if iface == "lo":
                continue
            link = by_name.get(iface, {"name": iface, "type": "ether"})
            if iface in view.wifi_ifaces():
                link["type"] = "wlan"
            link["provider_state"] = str(view.netd.get(iface, {}).get("OperationalState", link.get("state", "")))
            try:
                owner = view.owner(iface)
                link.update(provider_id=owner, state=view.state(iface, owner))
                if owner == NM:
                    link["provider_state"] = str(view.nm[iface].get("State", ""))
                elif iface in view.devices:
                    sta = view.objects[view.devices[iface]].get(STATION, {})
                    current = view.objects.get(sta.get("ConnectedNetwork"), {}).get(NETWORK, {})
                    link["ssid"] = str(current.get("Name", ""))
                    link["security"] = str(current.get("Type", ""))
                    if current:
                        _, signal = self.legacy.get_iw_wifi_info(iface)
                        link["signal"] = signal or 0
                elif link["type"] == "wlan":
                    info = self.legacy.wpa_status(iface)
                    if info:
                        wpa.append(iface)
                        link["ssid"] = info.get("ssid", "")
                        if info.get("wpa_state") != "COMPLETED":
                            link["state"] = "Disconnected"
            except NetworkError as err:
                link.update(provider_id="", state="Disconnected", error=str(err))
            link["connected"] = link["state"] == "Connected"
            if not link["connected"]:
                for key in ("ipv4", "ipv6", "dns"):
                    link[key] = []
                link["gateway"] = ""
                if link["state"] == "Disconnected":
                    link["ssid"] = ""
            links.append(link)

        online = [link for link in links if link["connected"]]
        active = next((link["name"] for link in online if link.get("gateway")),
                      online[0]["name"] if online else "")
        wireless = [l for l in links if l["type"] == "wlan"]
        wifi = {"interfaces": [l["name"] for l in wireless], "available": False}
        if wireless:
            primary = next((l for l in wireless if l["connected"]),
                           next((l for l in wireless if l["provider_id"]), wireless[0]))
            iface = primary["name"]
            wifi.update(interface=iface, primary_interface=iface)
            if primary["provider_id"] == NM:
                wifi["available"] = nm_status["wifi"]["available"]
            elif iface in view.devices:
                wifi["available"] = bool(view.objects[view.devices[iface]][DEVICE].get("Powered"))
            elif iface in wpa:
                wifi["available"] = True
            if primary["connected"]:
                wifi["connected"] = dict(interface=iface, ssid=primary.get("ssid", ""),
                                         signal=primary.get("signal", 0))
        return {"online": bool(active), "active_link": active, "wifi": wifi, "links": links,
                "systemd_networkd": {"active": bool(view.netd)}}

    def _revalidate(self, view, iface, owner):
        # A second observation can reject a visible conflict, not lock providers.
        fresh = self.providers.snapshot()
        if (fresh.owners != view.owners or fresh.devices.get(iface) != view.devices.get(iface)
                or (owner == NETD and fresh.netd_paths.get(iface) != view.netd_paths.get(iface))
                or fresh.owner(iface) != owner):
            raise NetworkError("owner_changed")
        return fresh

    def _target(self, iface):
        view = self.providers.snapshot()
        if view.unknown:
            # iwd discovery failed, so its devices are invisible: no owner of
            # this snapshot can be acted on.
            raise NetworkError("owner_unknown")
        try:
            name = view.wifi_target(iface)
        except NetworkError:
            # A networkd host may use wpa_supplicant, which is discoverable
            # through neither NetworkManager DeviceType nor an iwd station.
            links = [iface] if iface else list(view.netd)
            candidates = [n for n in links if n in view.netd and self.legacy.wpa_status(n)]
            if len(candidates) != 1:
                raise
            name = candidates[0]
        # Only an iwd station proves the association is not wpa_supplicant;
        # NetworkManager listing the device as unmanaged proves nothing.
        if name not in view.devices and name in view.netd and view.owner(name) == NETD:
            if self.legacy.wpa_status(name):
                return view, name, "wpa_supplicant"
        return view, name, view.owner(name)

    def scan(self, iface):
        view, name, owner = self._target(iface)
        if owner == NM:
            self._revalidate(view, name, NM)
            result = self.legacy.nm_wifi_scan(name)
        elif owner == "wpa_supplicant":
            self._revalidate(view, name, NETD)
            result = self.legacy.wpa_scan(name)
        else:
            path, _ = view.station(name)
            deadline = self.clock() + SCAN_TIMEOUT
            try:
                watch = self.watch(self.providers, path, view.iwd_owner())
            except ImportError:
                # Signal dispatch needs the GLib binding; without it an iwd
                # scan has no documented completion signal to wait on.
                raise NetworkError("scan_unavailable")
            try:
                if not watch.running:
                    self._revalidate(view, name, NETD)
                    self.providers.call(watch.owner, path, STATION, "Scan")
                if not watch.wait(max(0.0, deadline - self.clock())):
                    raise NetworkError("owner_changed" if watch.lost else "scan_timeout")
                ordered = self.providers.call(watch.owner, path, STATION, "GetOrderedNetworks")
            finally:
                watch.close()
            fresh = self._revalidate(view, name, NETD)
            current = fresh.station(name)[1].get("ConnectedNetwork")
            networks = []
            for obj, strength in ordered:
                props = fresh.objects.get(obj, {}).get(NETWORK, {})
                if not props.get("Name"):
                    continue
                networks.append({"ssid": str(props["Name"]), "security": str(props.get("Type", "unknown")),
                                 "signal": max(0, min(100, (int(strength) + 10000) // 50)),
                                 "connected": obj == current, "known": bool(props.get("KnownNetwork"))})
            result = {"success": True, "networks": networks}
        for entry in result["networks"]:
            entry["interface"] = name
        return result

    def connect(self, iface, ssid, password):
        if not ssid or any(c in (password or "") for c in "\r\n\0"):
            raise NetworkError("invalid_arg")
        view, name, owner = self._target(iface)
        if owner == NM:
            return self.legacy.nm_wifi_connect(ssid, password, name,
                                               lambda: self._revalidate(view, name, NM))
        if owner == "wpa_supplicant":
            raise NetworkError("connect_unsupported")
        view = self._revalidate(view, name, NETD)
        path, _ = view.station(name)
        matches = [obj for obj, props in view.objects.items()
                   if props.get(NETWORK, {}).get("Device") == path and props[NETWORK].get("Name") == ssid]
        if len(matches) != 1:
            raise NetworkError("network_not_unique" if matches else "network_not_found")
        if password:
            # Transitional iwctl agent receives the answer only over the input pipe.
            code, _, _ = self.legacy.run_cmd(["iwctl", "station", name, "connect", ssid],
                                              timeout=35, input_data=password + "\n")
            if code:
                raise NetworkError("association_failed")
        else:
            # Mutations go to the unique owner recorded in the snapshot, so a
            # restarted iwd cannot inherit an operation meant for the old one.
            self.providers.call(view.iwd_owner(), matches[0], NETWORK, "Connect", timeout=35)

        def ipv4_ready():
            fresh = self._revalidate(view, name, NETD)
            sta = fresh.station(name)[1]
            if sta.get("ConnectedNetwork") != matches[0] or sta.get("State") != "connected":
                raise NetworkError("association_lost")
            link = fresh.netd[name]
            if link.get("AdministrativeState") == "failed":
                raise NetworkError("ip_configuration_failed")
            return fresh.ready(name) and link.get("IPv4AddressState") == "routable"

        deadline = self.clock() + 30
        while True:
            if ipv4_ready():
                state = self.providers.dhcpv4_state(view, name)
                if ipv4_ready():
                    # State describes a link, not the iwd association that obtained a lease.
                    raise NetworkError("dhcp_unconfirmed" if state else "dhcp_status_unavailable")
            if self.clock() >= deadline:
                raise NetworkError("ip_configuration_timeout")
            self.sleep(0.5)

    def disconnect(self, iface):
        view, name, owner = self._target(iface)
        if owner == NM:
            self._revalidate(view, name, NM)
            return self.legacy.nm_wifi_disconnect(name)
        if owner == "wpa_supplicant":
            self._revalidate(view, name, NETD)
            code, _, _ = self.legacy.run_cmd(["wpa_cli", "-i", name, "disconnect"])
            return {"success": code == 0}
        return self._disconnect_station(view, name)

    def _disconnect_station(self, view, name):
        fresh = self._revalidate(view, name, NETD)
        path, station = fresh.station(name)
        if station.get("State") != "disconnected":
            self.providers.call(fresh.iwd_owner(), path, STATION, "Disconnect", timeout=15)
        return {"success": True}

    def link_action(self, action, iface):
        view = self.providers.snapshot()
        owner = view.owner(iface)
        if owner == NM:
            self._revalidate(view, iface, NM)
            return self.legacy.nm_link_action(action, iface)
        if iface in view.devices:
            # iwd owns the association, networkd the administrative link state:
            # an association needs a network name, up/down stays with networkd.
            if action == "connect":
                raise NetworkError("select_wifi_network")
            if action == "disconnect":
                return self._disconnect_station(view, iface)
        return self.legacy.netd_link_action(action, iface,
                                            lambda: self._revalidate(view, iface, NETD))

    def radio(self, state, iface):
        view, name, owner = self._target(iface)
        if state not in ("off", "on"):
            raise NetworkError("invalid_arg")
        if owner != NM:
            # networkd and iwd devices have no accepted radio operation in M2.
            raise NetworkError("radio_unavailable")
        fresh = self._revalidate(view, name, NM)
        wireless = set(fresh.wifi_ifaces())
        if any(fresh.owner(i) != NM for i in wireless):
            raise NetworkError("owner_conflict")
        for other in fresh.netd.keys() - wireless - {"lo"}:
            if self.legacy.wpa_status(other):
                raise NetworkError("owner_conflict")
            if not fresh.nm.get(other, {}).get("DeviceType"):
                raise NetworkError("owner_unknown")
        return self.legacy.wifi_radio(state, "NetworkManager")
