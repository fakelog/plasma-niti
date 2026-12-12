#pragma once

#include <QDBusArgument>
#include <QDBusConnection>
#include <QDBusMessage>
#include <QDBusPendingCallWatcher>
#include <QDBusPendingReply>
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
    }

    void refresh(std::function<void(const QStringList &, bool available)> done)
    {
        auto *watcher = request(QStringLiteral("ListTrustAnchors"));
        connect(watcher, &QDBusPendingCallWatcher::finished, this,
                [watcher, done = std::move(done)] {
                    const QDBusPendingReply<QStringList> reply(*watcher);
                    watcher->deleteLater();
                    if (reply.isError())
                        done({}, false);
                    else
                        done(reply.value(), true);
                });
    }

    void refreshManaged(std::function<void(const QList<ManagedTrustCandidate> &, bool)> done)
    {
        auto *watcher = request(QStringLiteral("ListManagedTrustCandidates"));
        connect(watcher, &QDBusPendingCallWatcher::finished, this,
                [watcher, done = std::move(done)] {
                    const auto reply = watcher->reply();
                    watcher->deleteLater();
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
    QDBusPendingCallWatcher *request(const QString &method)
    {
        const auto message = QDBusMessage::createMethodCall(
            QStringLiteral("org.niti.v1"), QStringLiteral("/org/niti/v1"),
            QStringLiteral("org.niti.v1.Credential"), method);
        return new QDBusPendingCallWatcher(m_bus.asyncCall(message), this);
    }

    const QDBusConnection m_bus;
};
