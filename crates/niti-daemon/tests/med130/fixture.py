"""External services and a passive control-plane trace on the private test buses."""

import json
import os
import sqlite3
import sys
import time

import dbus
import dbus.mainloop.glib
import dbus.service

sys.path.insert(0, sys.argv[1])
import secret_service_double as storage


NM = "org.freedesktop.NetworkManager"
ROOT = "/org/freedesktop/NetworkManager"
ACTIVE = NM + ".Connection.Active"
DEVICE = NM + ".Device"
PROFILE = NM + ".Settings.Connection"
SECURITY = "802-11-wireless-security"
PROPS = "org.freedesktop.DBus.Properties"
NETWORKD = "org.freedesktop.network1"
LINK = NETWORKD + ".Link"
CONTROL = "org.niti.test.Wifi"
USER = "org.niti.UserWifi1"
ALTERNATES = {
    "iwd": ("net.connman.iwd", "net.connman.iwd.Device", "Name"),
    "wpa": ("fi.w1.wpa_supplicant1", "fi.w1.wpa_supplicant1.Interface", "Ifname"),
    "modem": ("org.freedesktop.ModemManager1", "org.freedesktop.ModemManager1.Modem", "Device"),
}
bus = dbus.bus.BusConnection
path = dbus.ObjectPath
method = dbus.service.method
address = os.environ["DBUS_SYSTEM_BUS_ADDRESS"]
marker = sys.stdin.buffer.read()
assert marker
dbus.mainloop.glib.DBusGMainLoop(set_as_default=True)


class Trace:
    def __init__(self):
        self.entries = []
        self.waiting = []
        self.held = {}
        self.pending = {}
        self.events = []
        self.slot = 0
        self.running = None
        self.mode = ""
        self.epoch_lost = False
        self.daemon = None
        self.broker = None
        self.client = None
        self.violations = []

    def check(self, valid, what):
        if not valid:
            self.violations.append(what)

    def record(self, entry):
        self.entries.append(entry)
        for wait in list(self.waiting):
            name, count, done = wait
            if self.entries.count(name) >= count:
                self.waiting.remove(wait)
                done()

    def hold(self, gate, resume):
        self.check(gate not in self.held, "concurrent " + gate)
        self.held[gate] = resume
        self.record(gate)

    def committed(self, link):
        # A second connection can only observe committed state. Require the
        # exact operation and completed status, including on a reused link.
        with sqlite3.connect("file:state.sqlite3?mode=ro", uri=True) as conn:
            return conn.execute(
                "SELECT c.state, c.operation_id, o.status FROM connection_states c "
                "JOIN operations o ON c.operation_id=o.id WHERE c.link_name=?", (link,)
            ).fetchone()

    def watch(self, _, msg):
        sender = msg.get_sender()
        member = msg.get_member()
        if sender not in (self.daemon, self.broker):
            return
        if "h" in msg.get_signature():
            reply = msg.get_type() == dbus.lowlevel.MESSAGE_TYPE_METHOD_RETURN
            open_reply = sender == self.broker and msg.get_destination() == self.daemon
            authorize_reply = sender == self.daemon and msg.get_destination() == self.client
            self.check(reply and ((open_reply and msg.get_signature() == "h")
                                  or (authorize_reply and msg.get_signature() == "hst")),
                       "unexpected fd message")
            return dbus.lowlevel.HANDLER_RESULT_HANDLED
        args = msg.get_args_list(byte_arrays=True)
        self.check(marker not in repr(args).encode(), "marker on control plane")
        if self.mode.startswith("psk-") and msg.get_type() == dbus.lowlevel.MESSAGE_TYPE_METHOD_CALL:
            if msg.get_destination() == self.broker or msg.get_interface() in (USER, "org.niti.UserSecret1"):
                self.record("user-broker")
            if msg.get_interface() in ("org.niti.MachineWifi1", "org.niti.MachineSecret1"):
                self.check(False, "user Wi-Fi called machine broker")
            if msg.get_destination() in (NM, nm.get_unique_name()):
                self.check(member in ("Get", "GetAll", "GetDevices", "ListConnections",
                                      "GetSettings", "GetConnectionByUuid"), "non-read NM call")
        if msg.get_interface() == USER:
            self.check(msg.get_destination() == self.broker, "broker not addressed by unique name")
            self.pending[msg.get_serial()] = member
            if member == "Run":
                self.running = str(args[1])
            if member == "Prepare" and args[0] == "connect":
                self.check(msg.get_signature() == "ssssosost", "Prepare signature")
                self.check(args[1:8] == [self.client, first.uuid, first.ssid, first.device,
                                         nm.get_unique_name(), first.profile, first.name], "Prepare target")
                self.check(args[8] > self.now_ms(), "Prepare did not carry an absolute deadline")
            if member == "Save" and args[0] == self.slot and args[1] == "connect" and args[2] == first.active:
                committed = self.committed(first.name)
                self.record("save-state:" + str(committed[0] if committed else None))
            self.record(member)
        elif sender == self.broker and msg.get_destination() == self.daemon:
            call = self.pending.pop(msg.get_reply_serial(), None)
            if not call:
                return
            if msg.get_type() == dbus.lowlevel.MESSAGE_TYPE_ERROR:
                self.record(call + ":" + msg.get_error_name().split(".")[-1])
            else:
                if call == "Prepare":
                    self.slot = int(args[0])
                if call == "Run":
                    self.check(msg.get_signature() == "o" and args[0] in [l.active for l in links],
                               "Run receipt")
                    self.record("receipt:" + str(args[0]))
                self.record(call + ":ok")
            if call == "Cancel":
                self.record("cleanup-result")
        elif member == "ConnectionStateChanged":
            self.events.append(dict(args[0]))
            self.record(args[0]["state"])
        elif member == "ProfileChanged":
            self.check(False, "Wi-Fi created a Niti profile")
        elif sender == self.daemon and member in ("Get", "GetAll", "GetSettings", "ListLinks",
                                                   "GetManagedObjects"):
            if (self.mode == "lost-broker" and msg.get_path() == first.active
                    and first.phase == 2 and (member == "GetAll" or args[-1] == "Devices")):
                self.record("observed-live-activation")
            if "Run:ok" in self.entries and "Save" not in self.entries:
                self.record("confirm:" + str(msg.get_path()) + ":" + str(args[-1] if args else member))
        if msg.get_type() == dbus.lowlevel.MESSAGE_TYPE_METHOD_CALL:
            return dbus.lowlevel.HANDLER_RESULT_HANDLED

    @staticmethod
    def now_ms():
        return time.clock_gettime_ns(time.CLOCK_MONOTONIC) // 1_000_000


trace = Trace()


class Wifi:
    def __init__(self, index):
        self.name = f"wlan{index}"
        self.ssid = ["Lab", "Lab2"][index]
        self.uuid = f"ba90ad7e-3c6d-472d-b4cb-8d6bb0218c6{index}"
        self.profile = path(ROOT + f"/Settings/{index + 4}")
        self.device = path(ROOT + f"/Devices/{index + 2}")
        self.active = path(ROOT + f"/ActiveConnection/{index + 7}")
        self.replacement = path(ROOT + f"/ActiveConnection/{index + 17}")
        self.current = path("/")
        self.phase = 4

    def settings(self):
        interface = "eth0" if trace.mode == "other-interface" else self.name
        ssid, flags = self.ssid, 1
        if self is first and trace.mode in ("psk-0", "psk-2"):
            flags = 0 if trace.mode == "psk-0" else 2
        if self is second and trace.mode in ("psk-1-2", "psk-1-1"):
            interface, ssid = first.name, first.ssid
            flags = 2 if trace.mode == "psk-1-2" else 1
        return {"connection": {"uuid": self.uuid, "type": "802-11-wireless",
                               "interface-name": interface},
                "802-11-wireless": {"ssid": dbus.ByteArray(ssid.encode())},
                SECURITY: {"key-mgmt": "wpa-psk", "psk-flags": dbus.UInt32(flags)}}


links = [first, second] = [Wifi(0), Wifi(1)]


class Object(dbus.service.Object):
    def __init__(self, conn, location, link=None):
        self.link = link
        self.location = location
        super().__init__(conn, location)

    @dbus.service.signal(PROPS, signature="sa{sv}as")
    def PropertiesChanged(self, interface, changed, invalidated):
        pass


class Policy(Object):
    @method("org.freedesktop.PolicyKit1.Authority", in_signature="(sa{sv})sa{ss}us",
            out_signature="(bba{ss})", async_callbacks=("done", "failed"))
    def CheckAuthorization(self, subject, action, details, flags, cancel, done, failed):
        trace.record(str(action))
        if action == "org.niti.v1.secret.authorize" and trace.mode == "deny-authorize":
            # Refuse only the live Wi-Fi PSK authorization check. Other actions
            # (connect, disconnect, cancel) keep their ordinary decision.
            done((False, False, {}))
            return
        decision = (subject[0] == "system-bus-name", False, {})
        if action == "org.niti.v1.connection.connect" and trace.mode == "hold-authorization":
            trace.hold("authorizing", lambda: done(decision))
        else:
            done(decision)


class Login(Object):
    session = path("/org/freedesktop/login1/session/fixture")

    @method("org.freedesktop.login1.Manager", in_signature="u", out_signature="o")
    def GetSessionByPID(self, pid):
        driver = dbus.Interface(self.connection.get_object(
            "org.freedesktop.DBus", "/org/freedesktop/DBus", introspect=False),
            "org.freedesktop.DBus")
        if pid not in [driver.GetConnectionUnixProcessID(name) for name in (trace.client, trace.broker)]:
            raise dbus.DBusException("unknown session process")
        return self.session

    @method(PROPS, in_signature="s", out_signature="a{sv}")
    def GetAll(self, interface):
        assert self.location == self.session and interface == "org.freedesktop.login1.Session"
        return {"User": (dbus.UInt32(self.connection.get_unix_user(trace.client)),
                         path("/org/freedesktop/login1/user/fixture")),
                "Active": True, "Remote": False}


class Settings(Object):
    @method(NM + ".Settings", out_signature="ao")
    def ListConnections(self):
        if trace.mode == "psk-1-2":
            return [second.profile, first.profile]
        return [l.profile for l in links]

    @method(NM + ".Settings", in_signature="s", out_signature="o")
    def GetConnectionByUuid(self, uuid):
        return next(l.profile for l in links if uuid == l.uuid)


class Saved(Object):
    @method(PROFILE, out_signature="a{sa{sv}}")
    def GetSettings(self):
        if trace.mode.startswith("psk-"):
            trace.record("settings:" + self.link.uuid)
        return self.link.settings()

    @dbus.service.signal(PROFILE)
    def Updated(self):
        pass

    @dbus.service.signal(PROFILE)
    def Removed(self):
        pass


class Agents(Object):
    @method(NM + ".AgentManager", in_signature="su", sender_keyword="sender")
    def RegisterWithCapabilities(self, identifier, capabilities, sender=None):
        trace.check(identifier and capabilities == 0, "agent registration")
        trace.agent = sender
        trace.record("registered")

    @method(NM + ".AgentManager")
    def Unregister(self):
        trace.record("unregistered")


def disconnect(link, done, failed, device_wide=False, sender=None):
    def finish():
        if trace.mode == "disconnect-failure":
            # Device.Disconnect and exact receipt cleanup exercise different
            # paths. A definitive NetworkManager verdict about this exact
            # activation reaches the daemon's own dispatch as a refusal; other
            # callers keep the prior device-wide/Failed behavior.
            error = NM + ".PermissionDenied" if sender == trace.daemon else (
                NM + ".Device.NotActive" if device_wide else "org.freedesktop.DBus.Error.Failed")
            failed(dbus.DBusException("provider unavailable", name=error))
            return
        if trace.mode == "disconnect-ambiguous":
            # The call reached the provider but its outcome is unclassified:
            # a generic provider failure, never a definitive activation verdict.
            failed(dbus.DBusException("provider unavailable", name="org.freedesktop.DBus.Error.Failed"))
            return
        if device_wide or link.current == link.active:
            link.current = path("/")
        link.phase = 4
        active_objects[link.active].StateChanged(4, 1)
        if trace.mode == "disconnect-no-reply":
            failed(dbus.DBusException("fixture detail", name="org.freedesktop.DBus.Error.NoReply"))
        else:
            done()
    if trace.mode in ("hold-disconnect", "confirm-false", "confirm-error", "activating", "late"):
        trace.hold("disconnect-pending", finish)
    else:
        finish()


class Manager(Object):
    @method(NM, out_signature="ao")
    def GetDevices(self):
        return [l.device for l in links]

    @method(NM, in_signature="ooo", out_signature="o", sender_keyword="sender",
            message_keyword="message", async_callbacks=("done", "failed"))
    def ActivateConnection(self, profile, device, specific, done, failed, sender=None, message=None):
        link = next(l for l in links if l.profile == profile)
        if trace.mode == "psk-1-2":
            trace.check(link is first, "ineligible PSK profile activated")
        trace.check((device, specific, sender, message.get_destination()) ==
                    (link.device, "/", trace.agent, self.connection.get_unique_name()), "activation target")
        trace.record("activate")

        if trace.mode == "late-refusal":
            def refuse():
                trace.record("activation-refused")
                failed(dbus.DBusException("fixture detail", name="org.freedesktop.DBus.Error.AccessDenied"))

            trace.hold("activation-pending", refuse)
            return
        link.current = link.active
        if trace.mode == "lost-broker":
            # The request took effect but the broker vanishes before Run can
            # return the activation receipt to the daemon.
            link.phase = 2

            def no_reply():
                failed(dbus.DBusException("fixture detail", name="org.freedesktop.DBus.Error.NoReply"))

            trace.hold("activation-pending", no_reply)
            return
        link.phase = 1
        if trace.mode == "late":
            def reply():
                done(link.active)
                active_objects[link.active].StateChanged(link.phase, 1)

            trace.hold("activation-pending", reply)
            return
        done(link.active)

        def supplied(settings):
            trace.check(settings[SECURITY]["psk"].encode() == marker, "agent PSK")
            trace.record("supplied")

        def denied(error):
            trace.record("agent-rejected")

        self.connection.call_async(sender, ROOT + "/SecretAgent", NM + ".SecretAgent", "GetSecrets",
                                   "a{sa{sv}}osasu",
                                   (link.settings(), profile, SECURITY, [], 1), supplied, denied)

    @method(NM, in_signature="o", async_callbacks=("done", "failed"), sender_keyword="sender")
    def DeactivateConnection(self, active, done, failed, sender=None):
        trace.record("deactivate:" + str(active))
        trace.check(not trace.epoch_lost, "deactivated reused path")
        trace.check(self.connection == nm, "deactivated replacement owner")
        trace.check(sender != trace.daemon or "Connected" in trace.entries, "daemon attempted rollback")
        link = next(l for l in links if l.active == active)
        disconnect(link, done, failed, sender=sender)

    @dbus.service.signal(NM, signature="o")
    def DeviceRemoved(self, device):
        pass

    @dbus.service.signal(NM, signature="o")
    def DeviceAdded(self, device):
        pass


class Device(Object):
    @method(PROPS, in_signature="s", out_signature="a{sv}")
    def GetAll(self, interface):
        link = self.link
        activating = link.current == link.active and link.phase == 1
        state = 30 if link.current == "/" else (60 if activating else 100)
        available = [link.profile]
        if link is first and trace.mode in ("psk-1-2", "psk-1-1"):
            available.append(second.profile)
        return {"Interface": link.name, "DeviceType": dbus.UInt32(2), "Managed": True,
                "State": dbus.UInt32(state),
                "ActiveConnection": link.current,
                "AvailableConnections": dbus.Array(available, signature="o")}

    @method(PROPS, in_signature="ss", out_signature="v")
    def Get(self, interface, name):
        return self.GetAll(interface)[name]

    @method(DEVICE, async_callbacks=("done", "failed"))
    def Disconnect(self, done, failed):
        trace.record("device-disconnect:" + self.link.name)
        disconnect(self.link, done, failed, True)


class Active(Object):
    @method(PROPS, in_signature="s", out_signature="a{sv}")
    def GetAll(self, interface):
        link = self.link
        phase = link.phase if self.location == link.active else 2
        return {"State": dbus.UInt32(phase), "Connection": link.profile, "Uuid": link.uuid,
                "Devices": dbus.Array([link.device], signature="o")}

    @method(PROPS, in_signature="ss", out_signature="v", async_callbacks=("done", "failed"),
            sender_keyword="sender")
    def Get(self, interface, name, done, failed, sender=None):
        props = self.GetAll(interface)
        phase = props["State"]
        if name == "State" and sender == trace.daemon and phase == 2:
            trace.record("daemon-active")
            if self.location == self.link.active and self.link.current == self.link.replacement:
                trace.record("old-receipt-still-active")
            if trace.mode == "confirm-error":
                failed(dbus.DBusException("fixture detail", name="org.freedesktop.DBus.Error.Failed"))
                return
            if trace.mode == "confirm-false":
                props["State"] = dbus.UInt32(1)
            if trace.mode == "hold-confirm":
                # Arm once. The daemon must be able to query the exact receipt
                # again during cleanup, even after the broker disappears.
                trace.mode = ""
                trace.hold("confirm-pending", lambda: done(dbus.UInt32(2)))
                return
        if phase == 1 and name == "State" and sender != trace.daemon:
            trace.record("activating")
            done(phase)
            if trace.mode != "activating":
                self.link.phase = 2
                self.StateChanged(2, 1)
            return
        done(props[name])

    @dbus.service.signal(ACTIVE, signature="uu")
    def StateChanged(self, state, reason):
        pass


class Networkd(Object):
    @method(NETWORKD + ".Manager", out_signature="a(iso)")
    def ListLinks(self):
        result = [(2, "wlan0", "/link2"), (3, "wlan1", "/link3"), (4, "eth0", "/link4")]
        if trace.mode == "multiple":
            result.append((5, "wlan0", "/link5"))
        if trace.mode == "missing-link":
            result.pop(0)
        return result

    @method(PROPS, in_signature="ss", out_signature="v")
    def Get(self, interface, name):
        return "configured" if self.location == "/link4" or trace.mode == "networkd" else "unmanaged"


class Competitor(Object):
    def data(self, name):
        _, interface, prop = ALTERNATES[self.link]
        fields = {prop: name}
        if self.link == "modem":
            primary = "wlan0" if trace.mode == "modem-primary" else "ttyUSB0"
            net = "wlan0" if trace.mode == "modem-port" else "wwan0"
            fields["PrimaryPort"] = primary
            fields["Ports"] = dbus.Array([(primary, 3), (net, 2)], signature="(su)")
            if trace.mode == "missing-primary":
                del fields["PrimaryPort"]
            elif trace.mode == "missing-ports":
                del fields["Ports"]
            elif trace.mode == "malformed-primary":
                fields["PrimaryPort"] = dbus.UInt32(1)
            elif trace.mode == "malformed-ports":
                fields["Ports"] = dbus.Array([net], signature="s")
            elif trace.mode == "empty-port-name":
                fields["Ports"] = dbus.Array([(primary, 3), ("", 2)], signature="(su)")
        return {interface: fields}

    @method("org.freedesktop.DBus.ObjectManager", out_signature="a{oa{sa{sv}}}")
    def GetManagedObjects(self):
        data = self.data("wlan0" if trace.mode == self.link else "other")
        if trace.mode == "missing-" + self.link:
            _, interface, prop = ALTERNATES[self.link]
            del data[interface][prop]
        return {"/radio": data}

    @dbus.service.signal("org.freedesktop.DBus.ObjectManager", signature="oa{sa{sv}}")
    def InterfacesAdded(self, location, values):
        pass

    @dbus.service.signal("org.freedesktop.DBus.ObjectManager", signature="oas")
    def InterfacesRemoved(self, location, interfaces):
        pass


class Collection(storage.Collection):
    @method(storage.COLLECTION_IFACE, in_signature="a{ss}", out_signature="ao",
            async_callbacks=("done", "failed"))
    def SearchItems(self, attributes, done, failed):
        matches = storage.Collection.SearchItems(self, attributes)
        if trace.mode == "hold-search":
            trace.hold("before-storage", lambda: done(matches))
        else:
            done(matches)

    @method(storage.COLLECTION_IFACE, in_signature="a{sv}(oayays)b", out_signature="oo",
            async_callbacks=("done", "failed"))
    def CreateItem(self, properties, secret, replace, done, failed):
        trace.record("write")
        attrs = storage.item_properties(properties)["Attributes"]
        link = next(l for l in links if attrs["profile"] == "wifi:" + l.ssid)
        trace.check(attrs["key"] == "psk" and replace, "storage key or replace")
        trace.check(trace.committed(link.name) == ("Connected", trace.running, "completed"),
                    "write before matching Connected commit")
        trace.check(link.current == link.active and link.phase == 2, "write without activated receipt")
        trace.check(storage.open_secret(*secret[:3]) == marker, "encrypted PSK")

        def finish():
            if trace.mode == "store-failure":
                failed(dbus.DBusException("fixture detail", name="org.freedesktop.DBus.Error.Failed"))
                return
            result = storage.Collection.CreateItem(self, properties, secret, replace)
            trace.record("persisted")
            done(*result)

        if trace.mode == "hold-save":
            # CreateItem is already dispatched. Only the store mutation and
            # reply stay gated until the test releases "save-pending".
            trace.hold("save-pending", finish)
        elif trace.mode == "store-timeout":
            trace.hold("writing", finish)
        else:
            finish()


class Control(Object):
    @method(CONTROL, out_signature="t")
    def Monotonic(self):
        return trace.now_ms()

    @method(CONTROL, in_signature="sss", out_signature="s")
    def Observe(self, daemon, broker, client):
        if trace.daemon is not None:
            self.monitor.close()
            trace.pending.clear()
        trace.daemon, trace.broker, trace.client = daemon, broker, client
        self.monitor = bus(address)
        self.monitor.call_blocking("org.freedesktop.DBus", "/org/freedesktop/DBus",
                                   "org.freedesktop.DBus.Monitoring", "BecomeMonitor", "asu",
                                   ([f"sender='{daemon}'", f"sender='{broker}'"], 0))
        self.monitor.add_message_filter(trace.watch)
        return nm.get_unique_name()

    @method(CONTROL, in_signature="su", async_callbacks=("done", "failed"))
    def Wait(self, entry, count, done, failed):
        if trace.entries.count(entry) >= count:
            done()
        else:
            trace.waiting.append((entry, count, done))

    @method(CONTROL, in_signature="s")
    def Mode(self, mode):
        trace.mode = mode
        if mode == "store-unavailable":
            storage.STORE.mode = "unavailable"
        elif mode == "":
            storage.STORE.mode = "ok"
        if mode in ("store-failure", "store-timeout"):
            attributes = {"xdg:schema": "org.kde.niti.Secret", "application": "plasma-niti",
                          "profile": "wifi:Lab", "key": "psk"}
            previous = storage.STORE.add("wifi", attributes, os.urandom(16), "application/octet-stream")
            storage.publish(storage.Item, previous)

    @method(CONTROL, in_signature="s")
    def Release(self, gate):
        trace.held.pop(gate)()

    @method(CONTROL, in_signature="s")
    def Change(self, what):
        if what == "replacement":
            first.current = first.replacement
            device.PropertiesChanged(DEVICE, {"ActiveConnection": first.current}, [])
        elif what == "receipt-ended":
            first.phase = 4
            trace.record("old-receipt-ended")
            active_objects[first.active].StateChanged(4, 1)
        elif what == "settled":
            first.current = path("/")
            first.phase = 4
            trace.record("provider-settled")
            device.PropertiesChanged(DEVICE, {"ActiveConnection": first.current}, [])
            active_objects[first.active].StateChanged(4, 1)
        elif what == "restart":
            trace.epoch_lost = True
            nm.release_name(NM)
            replacement = bus(address)
            export_nm(replacement)
            replacement.request_name(NM)
        elif what == "device-reused":
            trace.epoch_lost = True
            manager.DeviceRemoved(first.device)
            manager.DeviceAdded(first.device)
        elif what == "cleanup-ready":
            active_objects[first.active].StateChanged(first.phase, 1)
        elif what == "profile-reused":
            saved.Removed()
            saved.Updated()
        elif what == "rename":
            device.PropertiesChanged(DEVICE, {"Interface": "renamed0"}, [])
            device.PropertiesChanged(DEVICE, {"Interface": "wlan0"}, [])
        elif what == "networkd":
            for state in ("configured", "unmanaged"):
                network_link.PropertiesChanged(LINK, {"AdministrativeState": state}, [])
        else:
            other = competitors[what]
            other.InterfacesAdded("/takeover", other.data("wlan0"))
            other.InterfacesRemoved("/takeover", [ALTERNATES[what][1]])

    @method(CONTROL, out_signature="s")
    def Snapshot(self):
        forbidden = {"delete", "set_secret"}
        if trace.mode != "saved-lookup" or trace.entries.count("org.niti.v1.secret.authorize") < 2:
            forbidden.update(("get_secret", "get_secrets"))
        trace.check(not any(forbidden.intersection(call) for call in storage.STORE.calls),
                    "old password read or restored")
        trace.check(not storage.STORE.plaintext_secrets_seen, "plain Secret Service session")
        return json.dumps(dict(entries=trace.entries, events=trace.events, slot=trace.slot,
                               current=first.current, violations=trace.violations))


objects = []


def export_nm(conn):
    manager = Manager(conn, ROOT)
    objects.extend([manager, Settings(conn, ROOT + "/Settings"), Agents(conn, ROOT + "/AgentManager")])
    active = {}
    profiles = {}
    devices = {}
    for link in links:
        profiles[link.profile] = Saved(conn, link.profile, link)
        devices[link.device] = Device(conn, link.device, link)
        active[link.active] = Active(conn, link.active, link)
        objects.extend([profiles[link.profile], devices[link.device],
                        active[link.active], Active(conn, link.replacement, link)])
    return manager, profiles[first.profile], devices[first.device], active


control = bus(address)
objects.append(Control(control, "/fixture"))
control.request_name(CONTROL)
if sys.argv[2:] == ["--processes"]:
    login = bus(address)
    objects.extend([Login(login, "/org/freedesktop/login1"), Login(login, Login.session)])
    login.request_name("org.freedesktop.login1")
    for name in ("org.niti.v1", "org.niti.UserSecret1.u2"):
        control.watch_name_owner(name, lambda owner, name=name: owner and trace.record(name))
policy = bus(address)
objects.append(Policy(policy, "/org/freedesktop/PolicyKit1/Authority"))
policy.request_name("org.freedesktop.PolicyKit1")
nm = bus(address)
manager, saved, device, active_objects = export_nm(nm)
nm.request_name(NM)
network = bus(address)
objects.append(Networkd(network, "/org/freedesktop/network1"))
network_link = Networkd(network, "/link2")
objects.extend(Networkd(network, f"/link{i}") for i in (3, 4, 5))
network.request_name(NETWORKD)
competitors = {}
for kind, (name, _, _) in ALTERNATES.items():
    conn = bus(address)
    competitors[kind] = Competitor(conn, "/", kind)
    conn.request_name(name)
storage.BUS = bus(os.environ["DBUS_SESSION_BUS_ADDRESS"])
storage.publish(storage.Service, storage.SERVICE_PATH)
storage.publish(Collection, storage.COLLECTION_PATH)
storage.publish(Collection, storage.DEFAULT_ALIAS_PATH)
storage.BUS.request_name(storage.BUS_NAME)
print("ready", flush=True)
storage._GLIB.g_main_loop_run(storage._GLIB.g_main_loop_new(None, 0))
