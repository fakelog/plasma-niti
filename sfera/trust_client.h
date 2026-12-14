#pragma once

#include "service_owner.h"

#include <QDBusArgument>
#include <QDBusConnection>
#include <QDBusMessage>
#include <QDBusPendingCallWatcher>
#include <QDBusPendingReply>
#include <QDBusServiceWatcher>
#include <QObject>
#include <QRegularExpression>
#include <QSet>
#include <QStringList>
#include <QUuid>
#include <QVariantMap>
#include <functional>
#include <utility>

struct ManagedTrustCandidate {
    QString credentialId, subject, issuer;
    bool sourceAvailable, managedAnchor;
};

class TrustClient : public QObject {
public:
    enum class Outcome { Success, Unavailable, Denied, NotInstalled, Unknown, Failed };

    explicit TrustClient(QDBusConnection bus, QObject *parent = nullptr,
                         std::function<void(bool)> ownerChanged = {})
        : QObject(parent), m_bus(std::move(bus))
    {
        auto *watcher = new QDBusServiceWatcher(service(), m_bus,
            QDBusServiceWatcher::WatchForOwnerChange, this);
        connect(watcher, &QDBusServiceWatcher::serviceOwnerChanged, this,
                [this, ownerChanged = std::move(ownerChanged)](const QString &, const QString &, const QString &owner) {
                    ++m_ownerEpoch;
                    invalidateSnapshot();
                    if (ownerChanged)
                        ownerChanged(!owner.isEmpty());
                });
    }

    void refresh(std::function<void(const QStringList &, bool available)> done)
    {
        request(QStringLiteral("ListTrustAnchors"),
                [done = std::move(done)](const QDBusMessage &reply, const QString &) {
                    if (reply.type() != QDBusMessage::ReplyMessage || reply.signature() != QStringLiteral("as"))
                        return done({}, false);
                    done(reply.arguments().constFirst().toStringList(), true);
                });
    }

    void refreshManaged(std::function<void(const QList<ManagedTrustCandidate> &, bool)> done)
    {
        invalidateSnapshot();
        if (m_writing)
            return done({}, false);
        request(QStringLiteral("ListManagedTrustCandidates"),
                [this, generation = m_generation, done = std::move(done)](
                    const QDBusMessage &reply, const QString &owner) {
                    if (generation != m_generation || reply.type() != QDBusMessage::ReplyMessage
                        || reply.signature() != QStringLiteral("aa{sv}")) {
                        done({}, false);
                        return;
                    }
                    const auto arguments = reply.arguments();
                    if (arguments.size() != 1
                        || arguments.constFirst().metaType() != QMetaType::fromType<QDBusArgument>()) {
                        done({}, false);
                        return;
                    }
                    const auto rows = qdbus_cast<QList<QVariantMap>>(
                        arguments.constFirst().value<QDBusArgument>());
                    QList<ManagedTrustCandidate> candidates;
                    QSet<QString> ids;
                    static const QRegularExpression fingerprint(QStringLiteral("\\Asha256:[0-9a-f]{64}\\z"));
                    for (const auto &row : rows) {
                        const auto id = row.value(QStringLiteral("credential_id"));
                        const auto subject = row.value(QStringLiteral("subject"));
                        const auto issuer = row.value(QStringLiteral("issuer"));
                        const auto source = row.value(QStringLiteral("source_available"));
                        const auto anchor = row.value(QStringLiteral("managed_anchor"));
                        if (id.metaType() != QMetaType::fromType<QString>()
                            || subject.metaType() != QMetaType::fromType<QString>()
                            || issuer.metaType() != QMetaType::fromType<QString>()
                            || source.metaType() != QMetaType::fromType<bool>()
                            || anchor.metaType() != QMetaType::fromType<bool>()
                            || !fingerprint.match(id.toString()).hasMatch()
                            || ids.contains(id.toString())
                            || (!source.toBool() && !anchor.toBool())) {
                            done({}, false);
                            return;
                        }
                        ids.insert(id.toString());
                        candidates.append({id.toString(), subject.toString(), issuer.toString(),
                                           source.toBool(), anchor.toBool()});
                    }
                    m_owner = owner;
                    m_candidates = candidates;
                    done(candidates, true);
                });
    }

    quint64 snapshot() const { return m_owner.isEmpty() ? 0 : m_generation; }

    void invalidateSnapshot()
    {
        ++m_generation;
        m_owner.clear();
        m_candidates.clear();
    }

    void setTrust(quint64 generation, const QString &id, bool trusted, std::function<void(Outcome)> done)
    {
        if (!generation || generation != snapshot() || m_writing)
            return done(Outcome::Unavailable);
        bool allowed = false;
        for (const auto &candidate : m_candidates) {
            if (candidate.credentialId == id)
                allowed = trusted ? candidate.sourceAvailable : candidate.managedAnchor;
        }
        if (!allowed)
            return done(Outcome::Unavailable);
        const auto owner = m_owner;
        invalidateSnapshot();
        m_writing = true;
        SferaUi::resolveOwner(this, m_bus, service(), false,
            [this, owner, id, trusted, generation = m_generation, done](const QString &current) {
                if (generation != m_generation || current != owner) {
                    m_writing = false;
                    return done(Outcome::Unavailable);
                }
                const auto token = QUuid::createUuid().toString(QUuid::WithoutBraces);
                send(owner, QStringLiteral("SetTrust"), {id, trusted, token},
                    [this, token, done](const QDBusMessage &reply, const QString &) {
                        m_writing = false;
                        done(outcome(reply, token));
                    });
            });
    }

private:
    static QString service() { return QStringLiteral("org.niti.v1"); }

    static Outcome outcome(const QDBusMessage &reply, const QString &token)
    {
        if (reply.type() == QDBusMessage::ErrorMessage) {
            const auto name = reply.errorName();
            if (name == "org.niti.error.AuthRequired")
                return Outcome::Denied;
            if (name == "org.niti.error.NotInstalled" || name == "org.freedesktop.DBus.Error.UnknownMethod")
                return Outcome::NotInstalled;
            if (name == "org.niti.error.InvalidArg" || name == "org.niti.error.NotFound"
                || name == "org.niti.error.Conflict" || name == "org.niti.error.Failed")
                return Outcome::Failed;
            return Outcome::Unknown;
        }
        if (reply.type() != QDBusMessage::ReplyMessage || reply.signature() != "a{sv}"
            || reply.arguments().size() != 1)
            return Outcome::Unknown;
        const auto values = qdbus_cast<QVariantMap>(reply.arguments().constFirst());
        const auto echoed = values.value("operation_id");
        return echoed.metaType() == QMetaType::fromType<QString>() && echoed.toString() == token
            ? Outcome::Success : Outcome::Unknown;
    }

    using Reply = std::function<void(const QDBusMessage &, const QString &)>;

    void request(const QString &method, Reply done)
    {
        SferaUi::resolveOwner(this, m_bus, service(), true, [this, method, done](const QString &owner) {
            if (owner.isEmpty())
                return done({}, {});
            send(owner, method, {}, done);
        });
    }

    void send(const QString &owner, const QString &method, const QVariantList &arguments, Reply done)
    {
        const auto epoch = m_ownerEpoch;
        auto message = QDBusMessage::createMethodCall(
            owner, QStringLiteral("/org/niti/v1"), QStringLiteral("org.niti.v1.Credential"), method);
        message.setArguments(arguments);
        auto *watcher = new QDBusPendingCallWatcher(m_bus.asyncCall(message), this);
        connect(watcher, &QDBusPendingCallWatcher::finished, this, [this, watcher, owner, epoch, done] {
            const auto reply = watcher->reply();
            watcher->deleteLater();
            if (epoch != m_ownerEpoch || (!reply.service().isEmpty() && reply.service() != owner))
                return done({}, {});
            SferaUi::resolveOwner(this, m_bus, service(), false,
                [this, owner, epoch, reply, done](const QString &current) {
                    if (epoch != m_ownerEpoch || current != owner)
                        return done({}, {});
                    done(reply, owner);
                });
        });
    }

    const QDBusConnection m_bus;
    quint64 m_ownerEpoch = 0;
    quint64 m_generation = 0;
    QString m_owner;
    QList<ManagedTrustCandidate> m_candidates;
    bool m_writing = false;
};
