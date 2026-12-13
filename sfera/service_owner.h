#pragma once

#include <QDBusConnection>
#include <QDBusMessage>
#include <QDBusPendingCallWatcher>
#include <QDBusPendingReply>
#include <QRegularExpression>
#include <functional>

namespace SferaUi {
inline bool isUniqueOwner(const QString &name)
{
    static const QRegularExpression pattern(QStringLiteral("\\A:[A-Za-z0-9_-]+(?:\\.[A-Za-z0-9_-]+)+\\z"));
    return name.size() <= 255 && pattern.match(name).hasMatch();
}

// Qt may omit the sender on a pending reply. Pin the destination before dispatch.
inline void resolveOwner(QObject *context, const QDBusConnection &bus, const QString &service,
                         bool activate, std::function<void(QString)> done)
{
    const auto request = [service](const QString &method) {
        auto message = QDBusMessage::createMethodCall(QStringLiteral("org.freedesktop.DBus"),
            QStringLiteral("/org/freedesktop/DBus"), QStringLiteral("org.freedesktop.DBus"), method);
        message << service;
        return message;
    };
    auto *watcher = new QDBusPendingCallWatcher(bus.asyncCall(request(QStringLiteral("GetNameOwner"))), context);
    QObject::connect(watcher, &QDBusPendingCallWatcher::finished, context, [=] {
        const QDBusPendingReply<QString> owner(*watcher);
        watcher->deleteLater();
        if (activate && owner.isError()
            && owner.error().name() == QStringLiteral("org.freedesktop.DBus.Error.NameHasNoOwner")) {
            auto start = request(QStringLiteral("StartServiceByName"));
            start << quint32(0);
            auto *pending = new QDBusPendingCallWatcher(bus.asyncCall(start), context);
            QObject::connect(pending, &QDBusPendingCallWatcher::finished, context, [=] {
                const QDBusPendingReply<quint32> result(*pending);
                pending->deleteLater();
                if (result.isError())
                    done({});
                else
                    resolveOwner(context, bus, service, false, done);
            });
            return;
        }
        done(!owner.isError() && isUniqueOwner(owner.value()) ? owner.value() : QString());
    });
}
}
