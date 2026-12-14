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
#include <QVariantMap>
#include <functional>
#include <utility>

struct ManagedTrustCandidate {
    QString credentialId, subject, issuer;
    bool sourceAvailable, managedAnchor;
};

class TrustClient : public QObject {
public:
    explicit TrustClient(QDBusConnection bus, QObject *parent = nullptr)
        : QObject(parent), m_bus(std::move(bus))
    {
        auto *watcher = new QDBusServiceWatcher(service(), m_bus,
            QDBusServiceWatcher::WatchForOwnerChange, this);
        connect(watcher, &QDBusServiceWatcher::serviceOwnerChanged, this,
                [this] { ++m_ownerEpoch; });
    }

    void refresh(std::function<void(const QStringList &, bool available)> done)
    {
        request(QStringLiteral("ListTrustAnchors"),
                [done = std::move(done)](const QDBusMessage &reply) {
                    if (reply.type() != QDBusMessage::ReplyMessage || reply.signature() != QStringLiteral("as"))
                        return done({}, false);
                    done(reply.arguments().constFirst().toStringList(), true);
                });
    }

    void refreshManaged(std::function<void(const QList<ManagedTrustCandidate> &, bool)> done)
    {
        request(QStringLiteral("ListManagedTrustCandidates"),
                [done = std::move(done)](const QDBusMessage &reply) {
                    if (reply.type() != QDBusMessage::ReplyMessage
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
                    done(candidates, true);
                });
    }

private:
    static QString service() { return QStringLiteral("org.niti.v1"); }

    void request(const QString &method, std::function<void(const QDBusMessage &)> done)
    {
        SferaUi::resolveOwner(this, m_bus, service(), true, [this, method, done](const QString &owner) {
            if (owner.isEmpty())
                return done({});
            const auto epoch = m_ownerEpoch;
            const auto message = QDBusMessage::createMethodCall(
                owner, QStringLiteral("/org/niti/v1"), QStringLiteral("org.niti.v1.Credential"), method);
            auto *watcher = new QDBusPendingCallWatcher(m_bus.asyncCall(message), this);
            connect(watcher, &QDBusPendingCallWatcher::finished, this, [this, watcher, owner, epoch, done] {
                const auto reply = watcher->reply();
                watcher->deleteLater();
                if (epoch != m_ownerEpoch || (!reply.service().isEmpty() && reply.service() != owner))
                    return done({});
                SferaUi::resolveOwner(this, m_bus, service(), false,
                    [this, owner, epoch, reply, done](const QString &current) {
                        done(epoch == m_ownerEpoch && current == owner ? reply : QDBusMessage{});
                    });
            });
        });
    }

    const QDBusConnection m_bus;
    quint64 m_ownerEpoch = 0;
};
