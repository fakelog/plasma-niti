#include "nitidbus.h"

#include <QDBusArgument>
#include <QDBusError>
#include <QDBusMetaType>
#include <QDBusPendingCallWatcher>
#include <QDBusServiceWatcher>
#include <QMap>
#include <QUuid>
#include <algorithm>

namespace {
const QString service = QStringLiteral("org.niti.v1");
const QString path = QStringLiteral("/org/niti/v1");
const QString connection = service + ".Connection";
const QString invalid = QStringLiteral("org.freedesktop.DBus.Error.InvalidSignature");
const QString unavailable = QStringLiteral("org.niti.error.ServiceUnavailable");
const QString iwd = QStringLiteral("net.connman.iwd");
const QString busDriver = QStringLiteral("org.freedesktop.DBus");
const QString noOwner = QStringLiteral("org.freedesktop.DBus.Error.NameHasNoOwner");
const QString unknownService = QStringLiteral("org.freedesktop.DBus.Error.ServiceUnknown");

bool validDiagnostic(const QVariantMap &row)
{
    static const QMap<QString, QString> levels{
        {"Validating", "info"}, {"PreparingCredentials", "info"}, {"StartingProvider", "info"},
        {"Connecting", "info"}, {"ApplyingNetworkPolicy", "info"}, {"Connected", "info"},
        {"Disconnected", "info"}, {"Cancelled", "info"}, {"Failed", "error"}, {"Lost", "warning"}
    };
    const auto message = row.value("message");
    const auto level = row.value("level");
    return row.size() == 3 && row.value("ts").typeId() == QMetaType::ULongLong
        && message.typeId() == QMetaType::QString && level.typeId() == QMetaType::QString
        && !level.toString().isEmpty() && levels.value(message.toString()) == level.toString();
}

QVariantMap dictionary(const QDBusMessage &message)
{
    return message.signature() == "a{sv}"
        ? qdbus_cast<QVariantMap>(message.arguments().first()) : QVariantMap{};
}

bool hasType(const QVariant &value, int type, const QString &signature)
{
    return value.typeId() == type || (value.typeId() == qMetaTypeId<QDBusArgument>()
        && qvariant_cast<QDBusArgument>(value).currentSignature() == signature);
}

bool profileMethods(const QVariant &section, QStringList &methods)
{
    if (!hasType(section, QMetaType::QVariantMap, "a{sv}"))
        return false;
    const auto fields = qdbus_cast<QVariantMap>(section);
    for (const auto key : {"profiles", "links", "lifecycle"}) {
        if (!hasType(fields.value(key), QMetaType::QStringList, "as"))
            return false;
    }
    methods = qdbus_cast<QStringList>(fields.value("profiles"));
    return !methods.contains(QString{}) && !methods.removeDuplicates();
}
}

NitiDbus::NitiDbus(const QDBusConnection &bus, QObject *parent)
    : NitiApi(parent), m_bus(bus)
{
    qDBusRegisterMetaType<QList<QVariantMap>>();
    m_bus.connect(service, path, connection, "ConnectionStateChanged", this, SLOT(connectionEvent(QDBusMessage)));
    m_bus.connect(service, path, connection, "ProfileChanged", this, SLOT(profileEvent(QDBusMessage)));
    m_bus.connect(service, path, connection, "CredentialChanged", this, SLOT(invalidateCredentials(QDBusMessage)));
    m_bus.connect(service, path, connection, "CapabilitiesChanged", this, SLOT(invalidateCapabilities(QDBusMessage)));
    auto *watcher = new QDBusServiceWatcher(service, bus, QDBusServiceWatcher::WatchForOwnerChange, this);
    connect(watcher, &QDBusServiceWatcher::serviceOwnerChanged, this,
            [this](const QString &name, const QString &previousOwner, const QString &owner) {
        if (name != service) {
            Q_EMIT networkTopologyChanged();
            return;
        }
        if (previousOwner.isEmpty() && !owner.isEmpty() && owner == m_resolvedOwner)
            return;
        ++m_generation;
        m_owner.clear();
        m_resolvedOwner.clear();
        Q_EMIT ownerChanged(!owner.isEmpty());
    });

    for (const auto &provider : {"net.connman.iwd", "org.freedesktop.network1",
                                 "org.freedesktop.NetworkManager", "fi.w1.wpa_supplicant1"}) {
        watcher->addWatchedService(provider);
        m_bus.connect(provider, {}, "org.freedesktop.DBus.Properties", "PropertiesChanged",
                      this, SLOT(invalidateNetwork(QDBusMessage)));
        for (const auto &member : {"InterfacesAdded", "InterfacesRemoved"}) {
            if (iwd == provider)
                m_bus.connect(provider, "/", "org.freedesktop.DBus.ObjectManager", member,
                              this, SLOT(iwdInterfacesChanged(QDBusMessage)));
            else
                m_bus.connect(provider, {}, "org.freedesktop.DBus.ObjectManager", member,
                              this, SLOT(invalidateNetwork(QDBusMessage)));
        }
    }
    for (const auto &member : {"DeviceAdded", "DeviceRemoved"})
        m_bus.connect("org.freedesktop.NetworkManager", "/org/freedesktop/NetworkManager",
                      "org.freedesktop.NetworkManager", member, "o",
                      this, SLOT(invalidateTopology(QDBusMessage)));
}

void NitiDbus::iwdInterfacesChanged(const QDBusMessage &message)
{
    const auto signature = message.signature();
    QStringList interfaces;
    if (signature == "oa{sa{sv}}")
        interfaces = qdbus_cast<QMap<QString, QVariantMap>>(message.arguments().at(1)).keys();
    else if (signature == "oas")
        interfaces = qdbus_cast<QStringList>(message.arguments().at(1));
    else
        return;
    if (interfaces.contains(iwd + ".Device") || interfaces.contains(iwd + ".Station"))
        Q_EMIT networkTopologyChanged();
    else
        Q_EMIT networkChanged();
}

void NitiDbus::profileEvent(const QDBusMessage &message)
{
    if (!isOwner(message))
        return;
    const auto event = dictionary(message);
    const auto change = event.value("change").toString();
    Q_EMIT profilesChanged(change == "saved" || change == "deleted"
                           ? event.value("profile_id").toString() : QString{}, change == "deleted");
}

void NitiDbus::connectionEvent(const QDBusMessage &message)
{
    if (!isOwner(message))
        return;
    const auto event = dictionary(message);
    QString failure;
    if (event.value("reason").toString() == "failed" && event.value("state").toString() == "Disconnected"
            && !event.value("profile_id").toString().isEmpty()) {
        static const QStringList known{"org.niti.error.AuthRequired", "org.niti.error.InvalidRequest",
            "org.niti.error.InvalidArg", "org.niti.error.NotFound", "org.niti.error.Conflict",
            "org.niti.error.NotInstalled", unavailable, "org.niti.error.Failed"};
        const auto error = event.value("error").toString();
        failure = known.contains(error) ? error : QStringLiteral("org.niti.error.Failed");
    }
    Q_EMIT linksChanged(failure);
}

void NitiDbus::discover(Discovery done)
{
    if (m_owner.isEmpty())
        resolveOwner(true, done);
    else
        readCapabilities(done);
}

void NitiDbus::resolveOwner(bool allowActivation, Discovery done)
{
    // Qt may omit the sender of method replies; resolve the owner before reading its catalog.
    auto request = QDBusMessage::createMethodCall(busDriver, "/org/freedesktop/DBus", busDriver, "GetNameOwner");
    request.setArguments({service});
    call(request, [this, done, allowActivation](const QDBusMessage &reply, QString error) {
        if (error == noOwner && allowActivation) {
            activate(done);
            return;
        }
        const auto owner = reply.signature() == "s" ? reply.arguments().first().toString() : QString{};
        if (!error.isEmpty() || !owner.startsWith(':')) {
            done({}, error == noOwner ? unavailable : (error.isEmpty() ? invalid : error));
            return;
        }
        m_resolvedOwner = owner;
        discoverOwner(owner, done);
    });
}

void NitiDbus::activate(Discovery done)
{
    auto request = QDBusMessage::createMethodCall(busDriver, "/org/freedesktop/DBus", busDriver, "StartServiceByName");
    request.setArguments({service, uint(0)});
    call(request, [this, done](const QDBusMessage &reply, QString error) {
        if (!error.isEmpty()) {
            done({}, error == unknownService ? QStringLiteral("org.niti.error.NotInstalled") : error);
            return;
        }
        const auto result = reply.signature() == "u" ? reply.arguments().first().toUInt() : 0u;
        if (result != 1 && result != 2) {
            done({}, invalid);
            return;
        }
        resolveOwner(false, done);
    });
}

void NitiDbus::discoverOwner(const QString &owner, Discovery done)
{
    call(owner, connection, "GetVersion", {}, [this, done, owner](const QDBusMessage &reply, QString error) {
        const auto version = dictionary(reply);
        const auto api = version.value("api");
        const auto contract = version.value("provider_contract");
        const auto milestone = version.value("milestone");
        if (!error.isEmpty() || api.typeId() != QMetaType::QString || api.toString() != service
                || contract.typeId() != QMetaType::QString || contract.toString() != "org.niti.provider.v1"
                || milestone.typeId() != QMetaType::QString || milestone.toString().isEmpty()) {
            done({}, error.isEmpty() ? invalid : error);
            return;
        }
        m_owner = owner;
        readCapabilities(done);
    });
}

void NitiDbus::readCapabilities(Discovery done)
{
    call(m_owner, connection, "GetCapabilities", {}, [done](const QDBusMessage &reply, QString error) {
        const auto fields = dictionary(reply);
        QStringList declared, implemented;
        if (!error.isEmpty() || !profileMethods(fields.value("declared"), declared)
                || !profileMethods(fields.value("implemented"), implemented)
                || !std::all_of(implemented.cbegin(), implemented.cend(),
                                [&declared](const QString &verb) { return declared.contains(verb); })) {
            done({}, error.isEmpty() ? invalid : error);
            return;
        }
        const auto observation = fields.value("vpn_observation");
        done({implemented, observation.typeId() == QMetaType::Bool && observation.toBool()}, {});
    });
}

void NitiDbus::call(const QString &destination, const QString &interface, const QString &method,
                    const QVariantList &arguments, Reply done)
{
    if (destination.isEmpty()) {
        done({}, unavailable);
        return;
    }
    auto request = QDBusMessage::createMethodCall(destination, path, interface, method);
    request.setArguments(arguments);
    call(request, done);
}

void NitiDbus::call(const QDBusMessage &request, Reply done)
{
    auto *watcher = new QDBusPendingCallWatcher(m_bus.asyncCall(request, 120000), this);
    connect(watcher, &QDBusPendingCallWatcher::finished, this,
            [this, done, destination = request.service(), generation = m_generation](QDBusPendingCallWatcher *pending) {
        pending->deleteLater();
        const auto reply = pending->reply();
        QString error;
        if (generation != m_generation)
            error = unavailable;
        else if (pending->isError()) {
            const auto dbusError = pending->error();
            error = dbusError.name();
            if (destination.startsWith(':') && (error == unknownService || error == noOwner))
                error = unavailable;
        } else if (destination.startsWith(':') && !reply.service().isEmpty() && reply.service() != destination)
            error = unavailable;
        done(reply, error);
    });
}

void NitiDbus::list(const QString &interface, const QString &method, const QVariantList &arguments,
                    const QString &key, Rows done)
{
    call(m_owner, interface, method, arguments, [key, done](const QDBusMessage &reply, QString error) {
        if (!error.isEmpty() || reply.signature() != "aa{sv}") {
            done({}, error.isEmpty() ? invalid : error);
            return;
        }
        const auto rows = qdbus_cast<QList<QVariantMap>>(reply.arguments().first());
        QVariantList result;
        for (auto row : rows) {
            if (key.isEmpty() ? !validDiagnostic(row)
                              : row.value(key).typeId() != QMetaType::QString || row.value(key).toString().isEmpty()) {
                done({}, invalid);
                return;
            }
            if (!key.isEmpty())
                row["id"] = row.value(key);
            result.append(row);
        }
        done(result, {});
    });
}

void NitiDbus::listProfiles(Rows done)
{
    list(service + ".Profile", "ListProfiles", {}, "profile_id", done);
}

void NitiDbus::listLinks(Rows done)
{
    list(connection, "ListLinks", {}, "link_name", done);
}

void NitiDbus::listCredentials(const QString &kind, Rows done)
{
    list(service + ".Credential", "ListCredentials", {kind}, "credential_id", done);
}

void NitiDbus::getEntries(const QString &operation, Rows done)
{
    list(service + ".Diagnostics", "GetEntries", {operation, 200u}, {}, done);
}

void NitiDbus::observeVpn(const QString &reference, Result done)
{
    call(m_owner, service + ".Profile", "ObserveVpn", {reference}, [done](const QDBusMessage &reply, QString error) {
        if (!error.isEmpty() || reply.signature() != "s") {
            done({}, error.isEmpty() ? invalid : error);
            return;
        }
        done(reply.arguments().first().toString(), {});
    });
}

void NitiDbus::writeProfile(const QString &method, const QVariant &payload, Result done)
{
    const auto token = QUuid::createUuid().toString(QUuid::WithoutBraces);
    call(m_owner, service + ".Profile", method, {payload, token}, [done, token](const QDBusMessage &reply, QString error) {
        if (error.isEmpty()) {
            const auto operation = dictionary(reply).value("operation_id");
            if (operation.typeId() != QMetaType::QString || operation.toString() != token)
                error = invalid;
        }
        done(error.isEmpty() ? token : QString{}, error);
    });
}
