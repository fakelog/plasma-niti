#include "machine_authorization.h"

#include <QByteArray>
#include <QDBusArgument>
#include <QDBusConnection>
#include <QDBusMessage>
#include <QDBusMetaType>
#include <QDBusPendingCall>
#include <QDBusPendingCallWatcher>
#include <QDBusPendingReply>
#include <QDBusServiceWatcher>
#include <QMap>
#include <QMetaObject>
#include <QMetaType>
#include <QObject>
#include <QString>
#include <QVariant>
#include <QVariantMap>

#include <cstring>
#include <functional>
#include <utility>

struct SferaMachineSubject {
    QString kind;
    QVariantMap details;
};

// CheckAuthorization takes its details as a{ss}; QMap<QString, QString> carries no
// D-Bus signature on its own, so a message argument of it would not marshal.
struct SferaMachineDetails {
    QMap<QString, QString> values;
};

struct SferaMachineDecision {
    bool authorized = false;
    bool challenge = false;
    QMap<QString, QString> details;
};

Q_DECLARE_METATYPE(SferaMachineSubject)
Q_DECLARE_METATYPE(SferaMachineDetails)

QDBusArgument &operator<<(QDBusArgument &argument, const SferaMachineSubject &subject)
{
    argument.beginStructure();
    argument << subject.kind << subject.details;
    argument.endStructure();
    return argument;
}

const QDBusArgument &operator>>(const QDBusArgument &argument, SferaMachineSubject &subject)
{
    argument.beginStructure();
    argument >> subject.kind >> subject.details;
    argument.endStructure();
    return argument;
}

QDBusArgument &operator<<(QDBusArgument &argument, const SferaMachineDetails &details)
{
    argument << details.values;
    return argument;
}

const QDBusArgument &operator>>(const QDBusArgument &argument, SferaMachineDetails &details)
{
    argument >> details.values;
    return argument;
}

const QDBusArgument &operator>>(const QDBusArgument &argument, SferaMachineDecision &decision)
{
    argument.beginStructure();
    argument >> decision.authorized >> decision.challenge >> decision.details;
    argument.endStructure();
    return argument;
}

namespace {
constexpr auto busService = "org.freedesktop.DBus";
constexpr auto busPath = "/org/freedesktop/DBus";
constexpr auto busInterface = "org.freedesktop.DBus";
constexpr auto authority = "org.freedesktop.PolicyKit1";
constexpr auto authorityPath = "/org/freedesktop/PolicyKit1/Authority";
constexpr auto authorityInterface = "org.freedesktop.PolicyKit1.Authority";
constexpr auto subjectKind = "system-bus-name";
constexpr auto decisionSignature = "(bba{ss})";
constexpr quint32 allowUserInteraction = 1;
constexpr int authorizationTimeoutMs = 120'000;

bool supportedAction(const char *action)
{
    return action != nullptr
        && (std::strcmp(action, SferaMachineAction::Read) == 0
            || std::strcmp(action, SferaMachineAction::Import) == 0
            || std::strcmp(action, SferaMachineAction::Delete) == 0);
}

bool uniqueName(const QString &name)
{
    return name.size() > 1 && name.startsWith(QLatin1Char(':'));
}

QDBusMessage busMethod(const char *method)
{
    return QDBusMessage::createMethodCall(QLatin1String(busService), QLatin1String(busPath),
                                          QLatin1String(busInterface), QLatin1String(method));
}

// Qt marshals a struct argument only with both its operators and its signature.
void registerMachineTypes()
{
    static const auto registered = [] {
        qDBusRegisterMetaType<SferaMachineSubject>();
        QDBusMetaType::registerCustomType(QMetaType::fromType<SferaMachineSubject>(),
                                          QByteArrayLiteral("(sa{sv})"));
        qDBusRegisterMetaType<SferaMachineDetails>();
        QDBusMetaType::registerCustomType(QMetaType::fromType<SferaMachineDetails>(),
                                          QByteArrayLiteral("a{ss}"));
        return true;
    }();
    Q_UNUSED(registered);
}

class MachineCheck final : public QObject {
public:
    MachineCheck(QDBusConnection bus, QString sender, QString action, bool interactive,
                 std::function<void(Authorization)> done, QObject *parent)
        : QObject(parent), m_bus(std::move(bus)), m_sender(std::move(sender)), m_action(std::move(action)),
          m_interactive(interactive), m_done(std::move(done))
    {
        registerMachineTypes();
        // Subscribed before the first exchange: a sender that disappears at any point of
        // it settles the check as a denial instead of leaving a decision pending.
        m_watcher.setConnection(m_bus);
        m_watcher.setWatchMode(QDBusServiceWatcher::WatchForUnregistration);
        m_watcher.addWatchedService(m_sender);
        connect(&m_watcher, &QDBusServiceWatcher::serviceUnregistered, this, [this](const QString &service) {
            if (service == m_sender)
                settle();
        });
    }

    void start()
    {
        QDBusMessage credentials = busMethod("GetConnectionCredentials");
        credentials << m_sender;
        await(m_bus.asyncCall(credentials), [this](QDBusPendingCallWatcher &watcher) {
            credentialsReady(watcher);
        });
    }

private:
    enum class Stage { Credentials, Policy, Liveness, Finished };

    template<typename Ready>
    void await(const QDBusPendingCall &pending, Ready ready)
    {
        auto *watcher = new QDBusPendingCallWatcher(pending, this);
        connect(watcher, &QDBusPendingCallWatcher::finished, this, [this, ready, watcher] {
            watcher->deleteLater();
            ready(*watcher);
        });
    }

    void credentialsReady(QDBusPendingCallWatcher &watcher)
    {
        if (m_stage != Stage::Credentials)
            return;
        const QDBusPendingReply<QVariantMap> reply(watcher);
        if (reply.isError() || !reply.isValid())
            return settle();
        const QVariant uid = reply.value().value(QStringLiteral("UnixUserID"));
        if (uid.metaType() != QMetaType::fromType<quint32>())
            return settle();
        // Kept before the decision so a denial still reports the verified UID.
        m_result.uid = uid.toUInt();
        m_stage = Stage::Policy;
        checkAuthorization();
    }

    void checkAuthorization()
    {
        SferaMachineSubject subject;
        subject.kind = QLatin1String(subjectKind);
        subject.details.insert(QStringLiteral("name"), m_sender);

        QDBusMessage check = QDBusMessage::createMethodCall(
            QLatin1String(authority), QLatin1String(authorityPath), QLatin1String(authorityInterface),
            QStringLiteral("CheckAuthorization"));
        QVariantList arguments;
        arguments << QVariant::fromValue(subject)
                  << QVariant::fromValue(m_action)
                  << QVariant::fromValue(SferaMachineDetails{})
                  << QVariant::fromValue(quint32(m_interactive ? allowUserInteraction : 0u))
                  << QVariant::fromValue(QString());
        check.setArguments(arguments);
        check.setInteractiveAuthorizationAllowed(m_interactive);
        await(m_bus.asyncCall(check, authorizationTimeoutMs),
              [this](QDBusPendingCallWatcher &watcher) { policyReady(watcher); });
    }

    void policyReady(QDBusPendingCallWatcher &watcher)
    {
        if (m_stage != Stage::Policy)
            return;
        const QDBusMessage reply = watcher.reply();
        if (reply.type() != QDBusMessage::ReplyMessage)
            return settle();
        const QVariantList arguments = reply.arguments();
        if (arguments.size() != 1
            || arguments.constFirst().metaType() != QMetaType::fromType<QDBusArgument>())
            return settle();
        const QDBusArgument argument = arguments.constFirst().value<QDBusArgument>();
        // Checked before demarshalling: libdbus aborts on a struct whose fields do not
        // match the expected types, and that must fail closed here instead.
        if (argument.currentType() != QDBusArgument::StructureType
            || argument.currentSignature() != QLatin1String(decisionSignature))
            return settle();
        SferaMachineDecision decision;
        argument >> decision;
        if (!decision.authorized)
            return settle();
        m_stage = Stage::Liveness;
        verifyLiveness();
    }

    // The authority's answer and the bus daemon's unregistration signal are sent by
    // different peers, so the signal can still be in flight here. The decision is only
    // granted after the daemon itself confirms the unique name is still owned.
    void verifyLiveness()
    {
        QDBusMessage owner = busMethod("GetNameOwner");
        owner << m_sender;
        await(m_bus.asyncCall(owner), [this](QDBusPendingCallWatcher &watcher) {
            livenessReady(watcher);
        });
    }

    void livenessReady(QDBusPendingCallWatcher &watcher)
    {
        if (m_stage != Stage::Liveness)
            return;
        const QDBusPendingReply<QString> reply(watcher);
        if (reply.isError() || !reply.isValid() || reply.value() != m_sender)
            return settle();
        m_result.allowed = true;
        settle();
    }

    void settle()
    {
        if (m_stage == Stage::Finished)
            return;
        m_stage = Stage::Finished;
        auto done = std::move(m_done);
        const Authorization result = m_result;
        QObject *target = parent();
        deleteLater();
        // Queued, so the caller is not re-entered from inside a pending-call handler; a
        // destroyed lifetime context discards it before it runs.
        if (target && done)
            QMetaObject::invokeMethod(target, [done = std::move(done), result] { done(result); },
                                      Qt::QueuedConnection);
    }

    QDBusConnection m_bus;
    QString m_sender;
    QString m_action;
    bool m_interactive;
    std::function<void(Authorization)> m_done;
    QDBusServiceWatcher m_watcher;
    Authorization m_result;
    Stage m_stage = Stage::Credentials;
};
}

void authorizeMachineSfera(const QDBusConnection &bus, const QDBusMessage &call, const char *action,
                           QObject *context, std::function<void(Authorization)> done)
{
    if (!context || !done)
        return;
    const QString sender = call.service();
    if (call.type() != QDBusMessage::MethodCallMessage || !supportedAction(action) || !uniqueName(sender)
        || !bus.isConnected()) {
        // Failures before any exchange are reported the same asynchronous way.
        QMetaObject::invokeMethod(context, [done = std::move(done)] { done(Authorization{}); },
                                  Qt::QueuedConnection);
        return;
    }
    auto *check = new MachineCheck(bus, sender, QString::fromLatin1(action),
                                   call.isInteractiveAuthorizationAllowed(), std::move(done), context);
    check->start();
}
