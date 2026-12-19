#pragma once

#include <QDBusConnection>
#include <QDBusMessage>
#include <QObject>
#include <QStringList>
#include <QVariantMap>
#include <functional>

class NitiApi : public QObject
{
    Q_OBJECT
public:
    using QObject::QObject;
    using Rows = std::function<void(QVariantList, QString)>;
    using Result = std::function<void(QString value, QString error)>;
    struct Capabilities {
        QStringList profileMethods;
        bool vpnObservation = false;
    };
    using Discovery = std::function<void(Capabilities, QString)>;

    virtual void discover(Discovery done) = 0;
    virtual void observeVpn(const QString &reference, Result done) = 0;
    virtual void listProfiles(Rows done) = 0;
    virtual void listLinks(Rows done) = 0;
    virtual void listCredentials(const QString &kind, Rows done) = 0;
    virtual void getEntries(const QString &operation, Rows done) = 0;
    virtual void writeProfile(const QString &method, const QVariant &payload, Result done) = 0;

Q_SIGNALS:
    void profilesChanged(const QString &id = {}, bool deleted = false);
    void linksChanged(const QString &failure = {});
    void capabilitiesChanged();
    void credentialsChanged();
    void ownerChanged(bool available);
    void networkChanged();
    void networkTopologyChanged();
};

class NitiDbus final : public NitiApi
{
    Q_OBJECT
public:
    explicit NitiDbus(const QDBusConnection &bus, QObject *parent = nullptr);
    void discover(Discovery done) override;
    void observeVpn(const QString &reference, Result done) override;
    void listProfiles(Rows done) override;
    void listLinks(Rows done) override;
    void listCredentials(const QString &kind, Rows done) override;
    void getEntries(const QString &operation, Rows done) override;
    void writeProfile(const QString &method, const QVariant &payload, Result done) override;

private Q_SLOTS:
    void invalidateCapabilities(const QDBusMessage &message) { if (isOwner(message)) Q_EMIT capabilitiesChanged(); }
    void profileEvent(const QDBusMessage &message);
    void connectionEvent(const QDBusMessage &message);
    void invalidateCredentials(const QDBusMessage &message) { if (isOwner(message)) Q_EMIT credentialsChanged(); }
    void invalidateNetwork(const QDBusMessage &) { Q_EMIT networkChanged(); }
    void invalidateTopology(const QDBusMessage &) { Q_EMIT networkTopologyChanged(); }
    void iwdInterfacesChanged(const QDBusMessage &message);

private:
    bool isOwner(const QDBusMessage &message) const { return !m_owner.isEmpty() && message.service() == m_owner; }
    using Reply = std::function<void(const QDBusMessage &, QString)>;
    void resolveOwner(bool allowActivation, Discovery done);
    void activate(Discovery done);
    void discoverOwner(const QString &owner, Discovery done);
    void readCapabilities(Discovery done);
    void list(const QString &interface, const QString &method, const QVariantList &arguments,
              const QString &key, Rows done);
    void call(const QString &destination, const QString &interface, const QString &method, const QVariantList &arguments,
              Reply done);
    void call(const QDBusMessage &request, Reply done);

    QDBusConnection m_bus;
    QString m_owner, m_resolvedOwner;
    quint64 m_generation = 0;
};
