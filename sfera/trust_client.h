#pragma once

#include <QDBusConnection>
#include <QDBusMessage>
#include <QDBusPendingCallWatcher>
#include <QDBusPendingReply>
#include <QObject>
#include <QStringList>
#include <functional>
#include <utility>

class TrustClient : public QObject {
public:
    explicit TrustClient(QDBusConnection bus, QObject *parent = nullptr)
        : QObject(parent), m_bus(std::move(bus))
    {
    }

    void refresh(std::function<void(const QStringList &, bool available)> done)
    {
        const auto request = QDBusMessage::createMethodCall(
            QStringLiteral("org.niti.v1"), QStringLiteral("/org/niti/v1"),
            QStringLiteral("org.niti.v1.Credential"), QStringLiteral("ListTrustAnchors"));
        auto *watcher = new QDBusPendingCallWatcher(m_bus.asyncCall(request), this);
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

private:
    const QDBusConnection m_bus;
};
