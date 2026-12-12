#include <gio/gio.h>

#include "auth.h"

#include <QDBusConnection>
#include <QDBusConnectionInterface>
#include <QDBusReply>
#include <QDBusUnixFileDescriptor>
#include <QUuid>

#include <cstring>
#include <limits>
#include <memory>
#include <unistd.h>

namespace {
template<typename T>
using GObjectPtr = std::unique_ptr<T, decltype(&g_object_unref)>;

constexpr auto authority = "org.freedesktop.PolicyKit1";
constexpr auto authorityPath = "/org/freedesktop/PolicyKit1/Authority";
constexpr auto authorityInterface = "org.freedesktop.PolicyKit1.Authority";
constexpr guint32 allowUserInteraction = 1;
constexpr int authorizationTimeoutMs = 120'000;
}

Authorization authorizeSfera(const QDBusConnection &bus, const QString &sender,
                             const char *action, bool interactive, GCancellable *cancellable)
{
    if (!sender.startsWith(u':') || !bus.interface()
        || (std::strcmp(action, SferaAction::Import) != 0
            && std::strcmp(action, SferaAction::Sign) != 0
            && std::strcmp(action, SferaAction::Delete) != 0))
        return {};
    const QDBusReply<QVariantMap> reply = bus.interface()->call(QStringLiteral("GetConnectionCredentials"), sender);
    if (!reply.isValid())
        return {};
    const auto credentials = reply.value();
    const auto uid = credentials.value(QStringLiteral("UnixUserID"));
    if (uid.metaType() != QMetaType::fromType<quint32>())
        return {};
    Authorization authorization;
    authorization.uid = static_cast<unsigned int>(uid.toUInt());
    const auto process = credentials.value(QStringLiteral("ProcessFD"));
    if (uid.toUInt() != ::geteuid()
        || uid.toUInt() > static_cast<quint32>(std::numeric_limits<gint>::max())
        || process.metaType() != QMetaType::fromType<QDBusUnixFileDescriptor>())
        return authorization;
    const auto fd = process.value<QDBusUnixFileDescriptor>();
    if (!fd.isValid())
        return authorization;

    const GObjectPtr<GDBusConnection> system(g_bus_get_sync(G_BUS_TYPE_SYSTEM, cancellable, nullptr), g_object_unref);
    if (!system)
        return authorization;
    const GObjectPtr<GUnixFDList> fds(g_unix_fd_list_new(), g_object_unref);
    const auto index = g_unix_fd_list_append(fds.get(), fd.fileDescriptor(), nullptr);
    if (index < 0)
        return authorization;

    GVariantBuilder processDetails;
    g_variant_builder_init(&processDetails, G_VARIANT_TYPE_VARDICT);
    g_variant_builder_add(&processDetails, "{sv}", "pidfd", g_variant_new_handle(index));
    g_variant_builder_add(&processDetails, "{sv}", "uid", g_variant_new_int32(static_cast<gint>(uid.toUInt())));
    GVariantBuilder details;
    g_variant_builder_init(&details, G_VARIANT_TYPE("a{ss}"));
    const auto token = QUuid::createUuid().toByteArray(QUuid::WithoutBraces);
    const auto parameters = g_variant_new("((sa{sv})sa{ss}us)", "unix-process", &processDetails, action, &details,
                                          interactive ? allowUserInteraction : 0u, token.constData());
    GError *error = nullptr;
    const std::unique_ptr<GVariant, decltype(&g_variant_unref)> result(
        g_dbus_connection_call_with_unix_fd_list_sync(system.get(), authority, authorityPath, authorityInterface,
                                                     "CheckAuthorization", parameters, G_VARIANT_TYPE("((bba{ss}))"),
                                                     G_DBUS_CALL_FLAGS_NONE, authorizationTimeoutMs, fds.get(), nullptr,
                                                     cancellable, &error),
        g_variant_unref);
    if (g_error_matches(error, G_IO_ERROR, G_IO_ERROR_CANCELLED)
        || g_error_matches(error, G_IO_ERROR, G_IO_ERROR_TIMED_OUT)) {
        const std::unique_ptr<GVariant, decltype(&g_variant_unref)> cancelled(
            g_dbus_connection_call_sync(system.get(), authority, authorityPath, authorityInterface,
                                        "CancelCheckAuthorization", g_variant_new("(s)", token.constData()),
                                        G_VARIANT_TYPE_UNIT, G_DBUS_CALL_FLAGS_NONE, -1, nullptr, nullptr),
            g_variant_unref);
    }
    g_clear_error(&error);
    if (!result)
        return authorization;
    gboolean allowed = FALSE;
    g_variant_get(result.get(), "((bb@a{ss}))", &allowed, nullptr, nullptr);
    authorization.allowed = allowed;
    return authorization;
}
