#!/usr/bin/env python3
"""Simulated polkit authority for the Sfera e2e contract suite.

This is NOT polkitd. It answers `org.freedesktop.PolicyKit1.Authority` so the
production broker's real libpolkit-gobject-1 client code runs unchanged; the
decision itself is made by this process and driven by the test.

The broker builds its subject from a pidfd (`polkit_unix_process_new_pidfd`), so
the call carries a Unix file descriptor in the subject details. This double is
therefore built on GDBus, which unmarshals `h` inside a variant; dbus-python
rejects such a message at dispatch time with "invalid file descriptor in
message", which would silently deny every operation.

The test-only interface `org.niti.sfera.test.Auth` holds the decision table, the
call log and a "hold" mode used to observe a call while it is still pending.
"""

import json
import os
import sys

import gi

gi.require_version("Gio", "2.0")
from gi.repository import Gio, GLib  # noqa: E402

BUS_NAME = "org.freedesktop.PolicyKit1"
AUTHORITY_PATH = "/org/freedesktop/PolicyKit1/Authority"
AUTHORITY_IFACE = "org.freedesktop.PolicyKit1.Authority"
CONTROL_PATH = "/org/niti/sfera/test"
CONTROL_IFACE = "org.niti.sfera.test.Auth"

DECISIONS = ("allow", "deny", "challenge", "unknown")

AUTHORITY_XML = f"""
<node>
  <interface name="{AUTHORITY_IFACE}">
    <method name="CheckAuthorization">
      <arg type="(sa{{sv}})" name="subject" direction="in"/>
      <arg type="s" name="action_id" direction="in"/>
      <arg type="a{{ss}}" name="details" direction="in"/>
      <arg type="u" name="flags" direction="in"/>
      <arg type="s" name="cancellation_id" direction="in"/>
      <arg type="(bba{{ss}})" name="result" direction="out"/>
    </method>
    <method name="CancelCheckAuthorization">
      <arg type="s" name="cancellation_id" direction="in"/>
    </method>
    <method name="EnumerateActions">
      <arg type="s" name="locale" direction="in"/>
      <arg type="a(ssssssuuua{{ss}})" name="actions" direction="out"/>
    </method>
    <method name="RegisterAuthenticationAgent">
      <arg type="(sa{{sv}})" name="subject" direction="in"/>
      <arg type="s" name="locale" direction="in"/>
    </method>
    <method name="UnregisterAuthenticationAgent">
      <arg type="(sa{{sv}})" name="subject" direction="in"/>
      <arg type="s" name="locale" direction="in"/>
    </method>
    <property name="BackendName" type="s" access="read"/>
    <property name="BackendVersion" type="s" access="read"/>
    <property name="BackendFeatures" type="u" access="read"/>
  </interface>
</node>
"""

CONTROL_XML = f"""
<node>
  <interface name="{CONTROL_IFACE}">
    <method name="SetDecision">
      <arg type="s" name="action_id" direction="in"/>
      <arg type="s" name="decision" direction="in"/>
    </method>
    <method name="SetDefaultDecision">
      <arg type="s" name="decision" direction="in"/>
    </method>
    <method name="SetHold">
      <arg type="b" name="enabled" direction="in"/>
    </method>
    <method name="Release">
    </method>
    <method name="Reset">
    </method>
    <method name="Calls">
      <arg type="s" name="json" direction="out"/>
    </method>
  </interface>
</node>
"""


class Decisions:
    def __init__(self):
        self.table = {}
        self.default = "unknown"
        self.calls = []
        self.hold = False
        self.pending = []

    def decide(self, action):
        return self.table.get(str(action), self.default)

    def record(self, entry):
        self.calls.append(entry)

    def reset(self):
        self.table.clear()
        self.default = "unknown"
        self.calls.clear()
        self.hold = False
        self.pending.clear()


STATE = Decisions()


def describe_subject(subject, fd_list):
    """Render the subject, resolving any fd index against the message fd list."""
    kind, details = subject
    described = {"kind": str(kind), "details": {}}
    fd_indices = []
    for key, value in details.items():
        name = str(key)
        if name == "pidfd":
            index = int(value)
            described["details"]["pidfd_index"] = index
            fd_indices.append(index)
            continue
        described["details"][name] = str(value)
    if fd_indices and fd_list is not None:
        available = fd_list.get_length()
        resolved = []
        for index in fd_indices:
            if index < available:
                fd = fd_list.get(index)
                if fd is not None and fd >= 0:
                    resolved.append(True)
                    os.close(fd)
                else:
                    resolved.append(False)
            else:
                resolved.append(False)
        described["pidfd_resolved"] = all(resolved)
    elif fd_indices:
        described["pidfd_resolved"] = False
    return described


def result_for(decision):
    # The out argument is one struct, so the reply is a tuple holding it.
    if decision == "unknown":
        # No policy for the action: an explicit deny, as fail-closed requires.
        return GLib.Variant("((bba{ss}))", ((False, False, {}),))
    if decision == "challenge":
        return GLib.Variant("((bba{ss}))", ((False, True, {"polkit.dismissed": "true"}),))
    return GLib.Variant("((bba{ss}))", ((decision == "allow", False, {}),))


def complete(invocation, subject, action_id):
    decision = STATE.decide(action_id)
    STATE.record({"method": "CheckAuthorization", "action_id": str(action_id),
                  "subject": subject, "decision": decision})
    invocation.return_value(result_for(decision))


class Authority:
    def __init__(self, connection, fd_list_supported=True):
        self.connection = connection
        self.fd_list_supported = fd_list_supported

    def register(self):
        self.connection.register_object(
            AUTHORITY_PATH, Gio.DBusNodeInfo.new_for_xml(AUTHORITY_XML).interfaces[0],
            self.on_method, self.on_get_property, None)

    def on_get_property(self, connection, sender, path, iface, prop):
        del connection, sender, path, iface
        values = {"BackendName": GLib.Variant("s", "simulated"),
                  "BackendVersion": GLib.Variant("s", "1"),
                  "BackendFeatures": GLib.Variant("u", 0)}
        return values[prop]

    def on_method(self, connection, sender, path, iface, method, parameters, invocation):
        del connection, path, iface
        try:
            self.dispatch(sender, method, parameters, invocation)
        except Exception as error:  # noqa: BLE001 - a handler bug must reply, never hang
            invocation.return_gerror(GLib.Error(f"{type(error).__name__}: {error}"))

    def dispatch(self, sender, method, parameters, invocation):
        if method == "CheckAuthorization":
            return self.check_authorization(sender, parameters, invocation)
        if method == "CancelCheckAuthorization":
            cancellation = parameters.get_child_value(0).get_string()
            STATE.record({"method": "CancelCheckAuthorization",
                          "cancellation_id": cancellation})
            invocation.return_value(None)
            return None
        if method == "RegisterAuthenticationAgent":
            STATE.record({"method": "RegisterAuthenticationAgent"})
            invocation.return_value(None)
            return None
        if method == "UnregisterAuthenticationAgent":
            STATE.record({"method": "UnregisterAuthenticationAgent"})
            invocation.return_value(None)
            return None
        if method == "EnumerateActions":
            invocation.return_value(GLib.Variant("(a(ssssssuuua{ss}))", ([],)))
            return None
        invocation.return_gerror(GLib.Error(f"no method {method}"))

    def check_authorization(self, sender, parameters, invocation):
        subject = parameters.get_child_value(0)
        action_id = parameters.get_child_value(1).get_string()
        flags = parameters.get_child_value(3).get_uint32()
        message = invocation.get_message()
        fd_list = message.get_unix_fd_list() if hasattr(message, "get_unix_fd_list") else None
        described = describe_subject(subject.unpack(), fd_list)
        STATE.record({"method": "Describe", "action_id": action_id,
                      "sender": str(sender), "subject": described, "flags": flags})
        if STATE.hold:
            STATE.pending.append((invocation, described, action_id))
            return None
        complete(invocation, described, action_id)


class Control:
    def register(self, connection):
        connection.register_object(
            CONTROL_PATH, Gio.DBusNodeInfo.new_for_xml(CONTROL_XML).interfaces[0],
            self.on_method, None, None)

    def on_method(self, connection, sender, path, iface, method, parameters, invocation):
        del connection, sender, path, iface
        try:
            self.dispatch(method, parameters, invocation)
        except Exception as error:  # noqa: BLE001 - a handler bug must reply, never hang
            invocation.return_gerror(GLib.Error(f"{type(error).__name__}: {error}"))

    def dispatch(self, method, parameters, invocation):
        if method == "SetDecision":
            action_id = parameters.get_child_value(0).get_string()
            decision = parameters.get_child_value(1).get_string()
            if decision not in DECISIONS:
                invocation.return_gerror(GLib.Error(f"unknown decision {decision}"))
                return None
            STATE.table[action_id] = decision
            return invocation.return_value(None)
        if method == "SetDefaultDecision":
            decision = parameters.get_child_value(0).get_string()
            if decision not in DECISIONS:
                invocation.return_gerror(GLib.Error(f"unknown decision {decision}"))
                return None
            STATE.default = decision
            return invocation.return_value(None)
        if method == "SetHold":
            STATE.hold = parameters.get_child_value(0).get_boolean()
            return invocation.return_value(None)
        if method == "Release":
            return self.release(invocation)
        if method == "Reset":
            STATE.reset()
            return invocation.return_value(None)
        if method == "Calls":
            return invocation.return_value(GLib.Variant("(s)", (json.dumps(STATE.calls),)))
        invocation.return_gerror(GLib.Error(f"no method {method}"))
        return None

    def release(self, invocation):
        pending, STATE.pending = STATE.pending, []
        for held, described, action_id in pending:
            complete(held, described, action_id)
        invocation.return_value(None)


def main():
    address = os.environ.get("DBUS_SYSTEM_BUS_ADDRESS")
    if not address:
        sys.exit("DBUS_SYSTEM_BUS_ADDRESS is not set")
    connection = Gio.DBusConnection.new_for_address_sync(
        address,
        Gio.DBusConnectionFlags.AUTHENTICATION_CLIENT
        | Gio.DBusConnectionFlags.MESSAGE_BUS_CONNECTION,
        None, None)
    Authority(connection).register()
    Control().register(connection)
    Gio.bus_own_name_on_connection(
        connection, BUS_NAME, Gio.BusNameOwnerFlags.NONE, None, None)
    print(f"polkit authority double owning {BUS_NAME}", flush=True)
    GLib.MainLoop().run()


if __name__ == "__main__":
    main()
