#!/usr/bin/env python3
"""Client side of the Sfera v1 contract, used only by the e2e cases.

It speaks the production wire contract (docs/api/SFERA.md) as a real client
does: a separately-named connection for import, a PKCS#12 file descriptor for
BeginImport, a one-time write channel returned by AuthorizeSecret, and plain
method calls for List/Sign/Delete. It never imports from the broker's sources.
"""

import os

import dbus
import dbus.mainloop.glib

SERVICE = "ru.medusa.sfera.Credentials1"
PATH = "/ru/medusa/sfera/Credentials1"
IFACE = "ru.medusa.sfera.Credentials1"
ERROR_PREFIX = "ru.medusa.sfera.Error."


class SferaError(Exception):
    def __init__(self, name, message=""):
        super().__init__(f"{name}: {message}" if message else name)
        self.name = name
        self.message = message

    @property
    def code(self):
        if self.name.startswith(ERROR_PREFIX):
            return self.name[len(ERROR_PREFIX):]
        return self.name


class Pending:
    """Outcome of one asynchronous D-Bus call."""

    def __init__(self):
        self.done = False
        self.fd = None
        self.error = None
        self.unexpected = None

    def settle(self, fd=None, error=None):
        self.done = True
        self.fd = fd
        self.error = error

    def pump(self, timeout):
        """Run the GLib loop until the call settles or the timeout expires."""
        from gi.repository import GLib
        context = GLib.MainContext.default()
        deadline = GLib.get_monotonic_time() + int(timeout * 1_000_000)
        try:
            while not self.done and GLib.get_monotonic_time() < deadline:
                while context.pending():
                    context.iteration(False)
                if not self.done:
                    GLib.usleep(1_000)
        except Exception as error:  # noqa: BLE001 - surface it, do not swallow
            self.unexpected = error
        return self.done

    def take(self):
        """Resolve to the fd, or raise the broker's error."""
        if self.unexpected is not None:
            raise self.unexpected
        if not self.done:
            raise AssertionError("the call did not settle")
        if self.error is not None:
            raise self.error
        return self.fd


def _wrap(error):
    return SferaError(error.get_dbus_name(), error.get_dbus_message())


class Sfera:
    """One client endpoint. Separate instances act as separate senders."""

    def __init__(self, address):
        self.address = address
        # A GLib main loop is required for asynchronous replies, which the
        # cancel-while-authorizing case needs on the same connection.
        dbus.mainloop.glib.DBusGMainLoop(set_as_default=True)
        self.bus = dbus.bus.BusConnection(address)
        self.name = self.bus.get_unique_name()
        self.object = self.bus.get_object(SERVICE, PATH)
        self.iface = dbus.Interface(self.object, IFACE)

    def close(self):
        self.bus.close()

    def begin_import(self, container_path):
        fd = os.open(container_path, os.O_RDONLY | os.O_CLOEXEC)
        try:
            return str(self.iface.BeginImport(dbus.types.UnixFd(fd)))
        except dbus.exceptions.DBusException as error:
            raise _wrap(error)
        finally:
            os.close(fd)

    def authorize_secret(self, operation, purpose="pkcs12_password"):
        """Return the one-time write channel of an authorized import."""
        try:
            fd = self.iface.AuthorizeSecret(operation, purpose)
        except dbus.exceptions.DBusException as error:
            raise _wrap(error)
        return fd.take()

    def authorize_secret_async(self, operation, purpose="pkcs12_password"):
        """Start AuthorizeSecret without blocking, so the same sender can Cancel.

        The reply is delivered through the GLib main loop, which the caller
        pumps; the returned Pending records the outcome.
        """
        pending = Pending()

        def on_reply(fd):
            pending.settle(fd=fd.take())

        def on_error(error):
            pending.settle(error=_wrap(error))

        self.iface.AuthorizeSecret(operation, purpose, reply_handler=on_reply,
                                   error_handler=on_error, timeout=90)
        return pending

    def finish_import(self, operation):
        try:
            return str(self.iface.FinishImport(operation))
        except dbus.exceptions.DBusException as error:
            raise _wrap(error)

    def cancel(self, operation):
        try:
            self.iface.Cancel(operation)
        except dbus.exceptions.DBusException as error:
            raise _wrap(error)

    def list(self):
        try:
            return [bytes(certificate) for certificate in self.iface.List()]
        except dbus.exceptions.DBusException as error:
            raise _wrap(error)

    def capabilities(self):
        try:
            return self.iface.GetCapabilities()
        except dbus.exceptions.DBusException as error:
            raise _wrap(error)

    def sign(self, credential, data):
        try:
            return bytes(self.iface.Sign(credential, dbus.ByteArray(data)))
        except dbus.exceptions.DBusException as error:
            raise _wrap(error)

    def delete(self, credential):
        """Delete one personal certificate and its key; the method returns no data."""
        try:
            self.iface.Delete(credential)
        except dbus.exceptions.DBusException as error:
            raise _wrap(error)


def write_password(channel, password):
    """Write the UTF-8 password into the one-time channel and close it."""
    try:
        payload = password.encode("utf-8")
        offset = 0
        while offset < len(payload):
            offset += os.write(channel, payload[offset:])
    finally:
        os.close(channel)


def import_identity(client, container_path, password):
    """Run the whole documented import sequence and return the credential id."""
    operation = client.begin_import(container_path)
    channel = client.authorize_secret(operation)
    write_password(channel, password)
    return client.finish_import(operation)


def owner_of(address, service=SERVICE):
    """True when the name has an owner on that bus, False otherwise."""
    bus = dbus.bus.BusConnection(address)
    try:
        bus.call_blocking("org.freedesktop.DBus", "/org/freedesktop/DBus",
                          "org.freedesktop.DBus", "GetNameOwner", "s", (service,))
    except dbus.exceptions.DBusException:
        return False
    finally:
        bus.close()
    return True
