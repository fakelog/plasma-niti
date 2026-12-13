#pragma once

#include <QDBusConnection>
#include <QDBusMessage>
#include <QDBusPendingCall>
#include <QDBusPendingCallWatcher>
#include <QDBusPendingReply>
#include <QDBusUnixFileDescriptor>
#include <QMetaObject>
#include <QMetaType>
#include <QObject>
#include <QRegularExpression>
#include <QString>
#include <QStringList>
#include <QVariant>

#include <functional>
#include <utility>

// Client of the machine-wide public certificate catalog. Every method is one
// explicit user action: it sends a single catalog call, never repeats it, never falls
// back to another store and keeps no timer, watcher or standing authorization.
class MachineClient : public QObject {
public:
    enum class Error { None, Denied, InvalidInput, InvalidCertificate, NotFound, StorageUnavailable, Failed, Unavailable, OutcomeUnknown };

    explicit MachineClient(QDBusConnection bus, QObject *parent = nullptr)
        : QObject(parent)
        , m_bus(std::move(bus))
    {
    }

    void list(const QString &owner, const QString &after, quint32 limit,
              std::function<void(Error, QStringList, QString)> done)
    {
        if (!done)
            return;
        if (limit < 1 || limit > maxPageSize || owner.isEmpty() != after.isEmpty()
            || (!owner.isEmpty() && (!isUniqueOwner(owner) || !isCanonicalId(after)))) {
            QMetaObject::invokeMethod(this,
                [done = std::move(done)] { done(Error::InvalidInput, QStringList(), QString()); },
                Qt::QueuedConnection);
            return;
        }
        auto send = [this, after, limit, done = std::move(done)](const QString &destination) {
            if (destination.isEmpty()) {
                done(Error::Unavailable, {}, {});
                return;
            }
            watch(request(destination, QStringLiteral("ListCertificates"), {after, limit}), false,
                  [done, after, limit, destination](Error error, const QDBusMessage &reply) {
                      QStringList ids;
                      if (error == Error::None && !parsePage(reply, after, limit, ids))
                          error = Error::Unavailable;
                      done(error, ids, error == Error::None ? destination : QString());
                  });
        };
        if (owner.isEmpty())
            resolveOwner(true, std::move(send));
        else
            send(owner);
    }

    void importCertificate(const QDBusUnixFileDescriptor &fd, std::function<void(Error, QString)> done,
                           std::function<void()> dispatched = {})
    {
        if (!done)
            return;
        if (!fd.isValid()) {
            QMetaObject::invokeMethod(this, [done = std::move(done)] { done(Error::InvalidInput, QString()); },
                                      Qt::QueuedConnection);
            return;
        }
        resolveOwner(true, [this, fd, done = std::move(done), dispatched](const QString &owner) {
            if (owner.isEmpty()) {
                done(Error::Unavailable, {});
                return;
            }
            const bool sent = watch(request(owner, QStringLiteral("ImportCertificate"), {QVariant::fromValue(fd)}), true,
                  [done](Error error, const QDBusMessage &reply) {
                      QString id;
                      if (error == Error::None && !parseId(reply, id))
                          error = Error::OutcomeUnknown;
                      done(error, error == Error::None ? id : QString());
                  });
            if (sent && dispatched)
                dispatched();
        });
    }

    void resolveOwner(bool activate, std::function<void(QString)> done)
    {
        auto message = busRequest(QStringLiteral("GetNameOwner"));
        auto *watcher = new QDBusPendingCallWatcher(m_bus.asyncCall(message), this);
        connect(watcher, &QDBusPendingCallWatcher::finished, this, [this, watcher, activate, done] {
            const QDBusPendingReply<QString> owner(*watcher);
            watcher->deleteLater();
            if (activate && owner.isError()
                && owner.error().name() == QStringLiteral("org.freedesktop.DBus.Error.NameHasNoOwner")) {
                auto start = busRequest(QStringLiteral("StartServiceByName"));
                start << quint32(0);
                auto *pending = new QDBusPendingCallWatcher(m_bus.asyncCall(start), this);
                connect(pending, &QDBusPendingCallWatcher::finished, this, [this, pending, done] {
                    const QDBusPendingReply<quint32> result(*pending);
                    pending->deleteLater();
                    if (result.isError())
                        done({});
                    else
                        resolveOwner(false, done);
                });
                return;
            }
            done(!owner.isError() && isUniqueOwner(owner.value()) ? owner.value() : QString());
        });
    }

    void remove(const QString &owner, const QString &id, std::function<void(Error)> done)
    {
        if (!done)
            return;
        if (!isUniqueOwner(owner) || !isCanonicalId(id)) {
            QMetaObject::invokeMethod(this, [done = std::move(done)] { done(Error::InvalidInput); },
                                      Qt::QueuedConnection);
            return;
        }
        QVariantList arguments;
        arguments << QVariant(id);
        watch(request(owner, QStringLiteral("DeleteCertificate"), arguments), true,
              [done = std::move(done)](Error error, const QDBusMessage &reply) {
                  if (error == Error::None && !isEmptyReply(reply))
                      error = Error::OutcomeUnknown;
                  done(error);
              });
    }

private:
    static constexpr auto serviceName = "ru.medusa.sfera.MachineCertificates1";
    static constexpr auto objectPath = "/ru/medusa/sfera/MachineCertificates1";
    static constexpr auto interfaceName = "ru.medusa.sfera.MachineCertificates1";
    static constexpr quint32 maxPageSize = 128;
    static QDBusMessage busRequest(const QString &method)
    {
        auto message = QDBusMessage::createMethodCall(QStringLiteral("org.freedesktop.DBus"),
            QStringLiteral("/org/freedesktop/DBus"), QStringLiteral("org.freedesktop.DBus"), method);
        message << QString::fromLatin1(serviceName);
        return message;
    }
    // The service may hold an interactive polkit decision for this long before it
    // settles the call, so the default D-Bus deadline would abandon a reply that is
    // still coming. The margin covers its sender checks, catalog I/O and delivery.
    static constexpr int authorizationTimeoutMs = 120'000;
    static constexpr int serviceMarginMs = 120'000;
    static constexpr int callTimeoutMs = authorizationTimeoutMs + serviceMarginMs;

    static bool isUniqueOwner(const QString &name)
    {
        static const QRegularExpression pattern(QStringLiteral("\\A:[A-Za-z0-9_-]+(?:\\.[A-Za-z0-9_-]+)+\\z"));
        return name.size() <= 255 && pattern.match(name).hasMatch();
    }

    static bool isCanonicalId(const QString &id)
    {
        static const QRegularExpression pattern(QStringLiteral("\\Asha256:[0-9a-f]{64}\\z"));
        return pattern.match(id).hasMatch();
    }

    static bool parsePage(const QDBusMessage &reply, const QString &after, quint32 limit, QStringList &ids)
    {
        if (reply.signature() != QStringLiteral("as"))
            return false;
        const QVariantList arguments = reply.arguments();
        if (arguments.size() != 1 || arguments.constFirst().metaType() != QMetaType::fromType<QStringList>())
            return false;
        const QStringList page = arguments.constFirst().toStringList();
        if (static_cast<quint64>(page.size()) > limit)
            return false;
        for (qsizetype index = 0; index < page.size(); ++index) {
            const QString &id = page.at(index);
            if (!isCanonicalId(id))
                return false;
            if (index > 0 && QString::compare(page.at(index - 1), id) >= 0)
                return false;
            if (!after.isEmpty() && QString::compare(id, after) <= 0)
                return false;
        }
        ids = page;
        return true;
    }

    static bool parseId(const QDBusMessage &reply, QString &id)
    {
        if (reply.signature() != QStringLiteral("s"))
            return false;
        const QVariantList arguments = reply.arguments();
        if (arguments.size() != 1 || arguments.constFirst().metaType() != QMetaType::fromType<QString>())
            return false;
        const QString value = arguments.constFirst().toString();
        if (!isCanonicalId(value))
            return false;
        id = value;
        return true;
    }

    static bool isEmptyReply(const QDBusMessage &reply)
    {
        return reply.signature().isEmpty() && reply.arguments().isEmpty();
    }

    static bool serviceError(const QString &name, Error &error)
    {
        struct Entry {
            const char *name;
            Error error;
        };
        static constexpr Entry entries[] = {
            {"ru.medusa.sfera.Error.Denied", Error::Denied},
            {"ru.medusa.sfera.Error.InvalidInput", Error::InvalidInput},
            {"ru.medusa.sfera.Error.InvalidCertificate", Error::InvalidCertificate},
            {"ru.medusa.sfera.Error.NotFound", Error::NotFound},
            {"ru.medusa.sfera.Error.StorageUnavailable", Error::StorageUnavailable},
            {"ru.medusa.sfera.Error.Failed", Error::Failed},
        };
        for (const auto &entry : entries) {
            if (name == QLatin1String(entry.name)) {
                error = entry.error;
                return true;
            }
        }
        return false;
    }

    // Only errors that prove the catalog never ran the call are reported as a
    // definite outcome of a write.
    static bool busError(const QString &name, Error &error)
    {
        if (name == QLatin1String("org.freedesktop.DBus.Error.AccessDenied")) {
            error = Error::Denied;
            return true;
        }
        static constexpr const char *absent[] = {
            "org.freedesktop.DBus.Error.Spawn.ExecFailed",
            "org.freedesktop.DBus.Error.ServiceUnknown",
            "org.freedesktop.DBus.Error.NameHasNoOwner",
            "org.freedesktop.DBus.Error.UnknownObject",
            "org.freedesktop.DBus.Error.UnknownInterface",
            "org.freedesktop.DBus.Error.UnknownMethod",
        };
        for (const char *candidate : absent) {
            if (name == QLatin1String(candidate)) {
                error = Error::Unavailable;
                return true;
            }
        }
        return false;
    }

    QDBusMessage request(const QString &destination, const QString &method, const QVariantList &arguments) const
    {
        auto message = QDBusMessage::createMethodCall(destination, QLatin1String(objectPath),
                                                      QLatin1String(interfaceName), method);
        message.setArguments(arguments);
        // Each call is a user action, so an interactive polkit prompt is allowed
        // for it; the service still decides whether one is needed.
        message.setInteractiveAuthorizationAllowed(true);
        return message;
    }

    // Reports the outcome exactly once, asynchronously, and only while this object
    // lives. No reply, a lost connection, an expired deadline or a reply that does
    // not match the contract leave a write unresolved.
    bool watch(const QDBusMessage &message, bool write, std::function<void(Error, const QDBusMessage &)> done)
    {
        if (!m_bus.isConnected()) {
            // Nothing was sent, so the outcome is known even for a write.
            QMetaObject::invokeMethod(
                this, [done = std::move(done)] { done(Error::Unavailable, QDBusMessage()); },
                Qt::QueuedConnection);
            return false;
        }
        auto *watcher = new QDBusPendingCallWatcher(m_bus.asyncCall(message, callTimeoutMs), this);
        connect(watcher, &QDBusPendingCallWatcher::finished, this,
                [watcher, write, destination = message.service(), done = std::move(done)] {
                    const QDBusMessage reply = watcher->reply();
                    watcher->deleteLater();
                    Error error = Error::None;
                    if (reply.type() == QDBusMessage::ErrorMessage) {
                        if (!serviceError(reply.errorName(), error) && !busError(reply.errorName(), error))
                            error = write ? Error::OutcomeUnknown : Error::Unavailable;
                    // Qt can omit the sender on pending replies. Each request targets a unique owner.
                    } else if (reply.type() != QDBusMessage::ReplyMessage
                               || (!reply.service().isEmpty() && reply.service() != destination)) {
                        error = write ? Error::OutcomeUnknown : Error::Unavailable;
                    }
                    done(error, reply);
                });
        return true;
    }

    const QDBusConnection m_bus;
};
