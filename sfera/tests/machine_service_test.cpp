#include "certificate.h"
#include "machine_catalog.h"
#include "machine_keys.h"
#include "machine_service.h"
#include "machine_test_panel.h"
#include "machine_test_keys.h"
#include "machine_pkcs11.h"
#include "machine_test_token.h"

#include <QCryptographicHash>
#include <QDBusArgument>
#include <QDBusConnection>
#include <QDBusConnectionInterface>
#include <QDBusMessage>
#include <QDBusMetaType>
#include <QDBusPendingCallWatcher>
#include <QDBusReply>
#include <QDBusUnixFileDescriptor>
#include <QDBusVariant>
#include <QDBusVirtualObject>
#include <QDir>
#include <QEventLoop>
#include <QFile>
#include <QFileInfo>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonValue>
#include <QMap>
#include <QPointer>
#include <QProcess>
#include <QScopeGuard>
#include <QStringList>
#include <QTemporaryDir>
#include <QTest>
#include <QTimer>
#include <QVariantMap>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <memory>
#include <utility>

#ifndef SFERA_TEST_FIXTURES
#error "SFERA_TEST_FIXTURES must name the Sfera certificate fixture directory"
#endif

namespace {
constexpr auto serviceName = "ru.medusa.sfera.MachineCertificates1";
constexpr auto servicePath = "/ru/medusa/sfera/MachineCertificates1";
constexpr auto serviceInterface = "ru.medusa.sfera.MachineCertificates1";
constexpr auto keysPath = "/ru/medusa/sfera/MachineKeys1";
constexpr auto keysInterface = "ru.medusa.sfera.MachineKeys1";
constexpr auto bindingAction = "ru.medusa.sfera.machine.binding";
constexpr auto signAction = "ru.medusa.sfera.machine.sign";
constexpr auto personalInterface = "ru.medusa.sfera.Credentials1";
constexpr auto authorityName = "org.freedesktop.PolicyKit1";
constexpr auto authorityPath = "/org/freedesktop/PolicyKit1/Authority";
constexpr auto authorityInterface = "org.freedesktop.PolicyKit1.Authority";
constexpr auto authoritySignature = "(sa{sv})sa{ss}us";
constexpr auto readAction = "ru.medusa.sfera.machine.read";
constexpr auto importAction = "ru.medusa.sfera.machine.import";
constexpr auto deleteAction = "ru.medusa.sfera.machine.delete";
constexpr auto errorPrefix = "ru.medusa.sfera.Error.";
constexpr auto serverConnection = "sfera-machine-service-test-server";
constexpr auto clientConnection = "sfera-machine-service-test-client";
constexpr auto authorityConnection = "sfera-machine-service-test-authority";
constexpr qint64 maxImportSize = 16 * 1024 * 1024;
constexpr int callTimeoutMs = 5000;

// The authority answers on its own connection so a message from the service
// connection is still recorded as such by the fixture.
constexpr auto authorityXml = R"xml(<node>
  <interface name="org.freedesktop.PolicyKit1.Authority">
    <method name="CheckAuthorization">
      <arg type="(sa{sv})" name="subject" direction="in"/>
      <arg type="s" name="action_id" direction="in"/>
      <arg type="a{ss}" name="details" direction="in"/>
      <arg type="u" name="flags" direction="in"/>
      <arg type="s" name="cancellation_id" direction="in"/>
      <arg type="(bba{ss})" name="result" direction="out"/>
    </method>
    <method name="CancelCheckAuthorization">
      <arg type="s" name="cancellation_id" direction="in"/>
    </method>
  </interface>
</node>
)xml";

QFileDevice::Permissions privatePermissions()
{
    return QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ExeOwner;
}

bool isPrivateDirectory(const QString &path)
{
    const auto permissions = QFileInfo(path).permissions();
    return (permissions & privatePermissions()) == privatePermissions()
        && !(permissions & (QFileDevice::ReadGroup | QFileDevice::WriteGroup | QFileDevice::ExeGroup
                            | QFileDevice::ReadOther | QFileDevice::WriteOther
                            | QFileDevice::ExeOther));
}

bool createPrivateDirectory(const QString &path)
{
    return QDir().mkdir(path) && QFile::setPermissions(path, privatePermissions())
        && isPrivateDirectory(path);
}

QByteArray readFixture(const QString &name)
{
    QFile file(QStringLiteral(SFERA_TEST_FIXTURES) + QStringLiteral("/") + name);
    if (!file.open(QIODevice::ReadOnly))
        return {};
    return file.readAll();
}

QByteArray derFromPem(const QByteArray &pem)
{
    const auto begin = QByteArrayLiteral("-----BEGIN CERTIFICATE-----");
    const auto end = QByteArrayLiteral("-----END CERTIFICATE-----");
    const auto trimmed = pem.trimmed();
    if (!trimmed.startsWith(begin) || !trimmed.endsWith(end))
        return {};
    auto encoded = trimmed.sliced(begin.size(), trimmed.size() - begin.size() - end.size());
    encoded.replace("\r", "").replace("\n", "").replace(" ", "").replace("\t", "");
    return QByteArray::fromBase64(encoded);
}

QByteArray catalogId(const QByteArray &der)
{
    return QByteArrayLiteral("sha256:")
        + QCryptographicHash::hash(der, QCryptographicHash::Sha256).toHex();
}

QStringList sortedIdentifiers(std::initializer_list<QByteArray> ids)
{
    QList<QByteArray> order(ids);
    std::sort(order.begin(), order.end());
    QStringList result;
    for (const auto &id : order)
        result.append(QString::fromLatin1(id));
    return result;
}

QVariantMap readVariantMap(const QDBusArgument &argument)
{
    QVariantMap map;
    argument.beginMap();
    while (!argument.atEnd()) {
        argument.beginMapEntry();
        QString key;
        QDBusVariant value;
        argument >> key >> value;
        argument.endMapEntry();
        map.insert(key, value.variant());
    }
    argument.endMap();
    return map;
}

QMap<QString, QString> readStringMap(const QDBusArgument &argument)
{
    QMap<QString, QString> map;
    argument.beginMap();
    while (!argument.atEnd()) {
        argument.beginMapEntry();
        QString key;
        QString value;
        argument >> key >> value;
        argument.endMapEntry();
        map.insert(key, value);
    }
    argument.endMap();
    return map;
}

// CheckAuthorization's single out argument is the struct (bba{ss}).
QVariant authorizationResult(bool allowed)
{
    QDBusArgument argument;
    argument.beginStructure();
    argument << allowed << false;
    argument.beginMap(QMetaType::fromType<QString>(), QMetaType::fromType<QString>());
    argument.endMap();
    argument.endStructure();
    return QVariant::fromValue(argument);
}

int openPath(const QString &path, int flags, mode_t mode = 0600)
{
    return ::open(QFile::encodeName(path).constData(), flags | O_CLOEXEC, mode);
}

bool writeFile(const QString &path, const QByteArray &contents)
{
    const int fd = openPath(path, O_WRONLY | O_CREAT | O_TRUNC);
    if (fd < 0)
        return false;
    const auto close = qScopeGuard([&] { ::close(fd); });
    qsizetype written = 0;
    while (written < contents.size()) {
        const auto count = ::write(fd, contents.constData() + written,
                                   static_cast<size_t>(contents.size() - written));
        if (count <= 0)
            return false;
        written += count;
    }
    return true;
}

// QDBusUnixFileDescriptor owns a duplicate of the descriptor it is given, so
// the caller keeps and closes its own.
struct AuthorityCheck {
    QString caller;
    QString signature;
    QString subjectKind;
    QVariantMap subjectDetails;
    QString action;
    QMap<QString, QString> details;
    uint flags = 0;
};

class Authority : public QDBusVirtualObject {
public:
    enum class Decision { Allow, Deny, Malformed, Failure };

    QString introspect(const QString &path) const override
    {
        return path == QLatin1String(authorityPath) ? QString::fromLatin1(authorityXml) : QString();
    }

    bool handleMessage(const QDBusMessage &message, const QDBusConnection &connection) override;

    void setDecision(Decision decision) { m_decision = decision; }
    const QList<AuthorityCheck> &checks() const { return m_checks; }
    const QStringList &unexpected() const { return m_unexpected; }

private:
    Decision m_decision = Decision::Allow;
    QList<AuthorityCheck> m_checks;
    QStringList m_unexpected;
};

bool Authority::handleMessage(const QDBusMessage &message, const QDBusConnection &connection)
{
    if (message.interface() == QLatin1String(authorityInterface)
        && (message.member() == QLatin1String("CancelCheckAuthorization")
            || message.member() == QLatin1String("RegisterAuthenticationAgent")
            || message.member() == QLatin1String("UnregisterAuthenticationAgent")))
        return connection.send(message.createReply());
    if (message.interface() == QLatin1String("org.freedesktop.DBus.Properties")
        && message.member() == QLatin1String("Get")) {
        const auto property = message.arguments().value(1).toString();
        const QVariant value = property == QLatin1String("BackendFeatures")
            ? QVariant(0u)
            : QVariant(property == QLatin1String("BackendVersion") ? QStringLiteral("1")
                                                                   : QStringLiteral("simulated"));
        return connection.send(message.createReply({QVariant::fromValue(QDBusVariant(value))}));
    }
    if (message.interface() != QLatin1String(authorityInterface)
        || message.member() != QLatin1String("CheckAuthorization")
        || message.signature() != QLatin1String(authoritySignature)
        || message.arguments().size() != 5) {
        m_unexpected.append(message.interface() + QLatin1Char('.') + message.member()
                            + QLatin1Char('/') + message.signature());
        return connection.send(message.createErrorReply(
            QStringLiteral("org.niti.sfera.test.UnexpectedAuthorityCall"),
            QStringLiteral("fixture received an unexpected authority call")));
    }

    AuthorityCheck check;
    check.caller = message.service();
    check.signature = message.signature();
    const QDBusArgument subject = qvariant_cast<QDBusArgument>(message.arguments().at(0));
    subject.beginStructure();
    subject >> check.subjectKind;
    check.subjectDetails = readVariantMap(subject);
    subject.endStructure();
    check.action = message.arguments().at(1).toString();
    check.details = readStringMap(qvariant_cast<QDBusArgument>(message.arguments().at(2)));
    check.flags = message.arguments().at(3).toUInt();
    m_checks.append(check);

    switch (m_decision) {
    case Decision::Allow:
        return connection.send(message.createReply({authorizationResult(true)}));
    case Decision::Malformed:
        return connection.send(message.createReply({QVariant(true)}));
    case Decision::Failure:
        return connection.send(message.createErrorReply(
            QStringLiteral("org.freedesktop.DBus.Error.AccessDenied"),
            QStringLiteral("fixture authority failure")));
    case Decision::Deny:
        break;
    }
    return connection.send(message.createReply({authorizationResult(false)}));
}

// One asynchronous call kept alive until its reply arrives: a blocking call
// would stall the doubles, which are served by this same event loop.
class Invocation {
public:
    Invocation(QDBusConnection &connection, const QDBusMessage &message)
        : m_watcher(new QDBusPendingCallWatcher(connection.asyncCall(message, callTimeoutMs)))
    {
        QObject::connect(m_watcher, &QDBusPendingCallWatcher::finished, m_watcher,
                         [this](QDBusPendingCallWatcher *watcher) {
                             m_reply = watcher->reply();
                             m_finished = true;
                             watcher->deleteLater();
                         });
    }
    Invocation(const Invocation &) = delete;
    Invocation &operator=(const Invocation &) = delete;
    ~Invocation()
    {
        if (m_watcher)
            QObject::disconnect(m_watcher, nullptr, nullptr, nullptr);
    }

    bool wait(int timeout)
    {
        if (m_finished)
            return true;
        QEventLoop loop;
        QTimer timer;
        timer.setSingleShot(true);
        QObject::connect(&timer, &QTimer::timeout, &loop, &QEventLoop::quit);
        QObject::connect(m_watcher, &QDBusPendingCallWatcher::finished, &loop, &QEventLoop::quit);
        timer.start(timeout);
        loop.exec();
        return m_finished;
    }

    QDBusMessage reply() const { return m_reply; }

private:
    QPointer<QDBusPendingCallWatcher> m_watcher;
    QDBusMessage m_reply;
    bool m_finished = false;
};

// The authority, service and direct test client have separate connections.
// The panel uses Qt's default systemBus connection on the same private bus.
QString bindingPath(const QString &directory, const QByteArray &id)
{
    return directory + "/" + QString::fromLatin1(id.mid(7)) + ".binding";
}

bool provision(const QString &directory, const QByteArray &id, const QByteArray &module = "fixture.so")
{
    const auto path = bindingPath(directory, id);
    const auto serial = QByteArray("SFERA-TEST-00001").toHex();
    return writeFile(path, "v1 " + id + " " + module + " " + serial + " 01\n")
        && ::chmod(QFile::encodeName(path).constData(), 0640) == 0;
}

class Fixture {
public:
    explicit Fixture(const QString &tag)
        : m_server(QString::fromLatin1(serverConnection))
        , m_client(QString::fromLatin1(clientConnection))
        , m_authorityBus(QString::fromLatin1(authorityConnection))
        , m_sandbox(QStringLiteral("/tmp/sfera-machine-service-") + tag + QStringLiteral("-XXXXXX"))
    {
    }
    Fixture(const Fixture &) = delete;
    Fixture &operator=(const Fixture &) = delete;

    ~Fixture()
    {
        if (!m_server.isConnected())
            return;
        if (m_objectRegistered) {
            m_server.unregisterObject(QString::fromLatin1(servicePath));
            m_server.unregisterObject(QString::fromLatin1(keysPath));
        }
        m_service.reset();
        m_server.unregisterService(QString::fromLatin1(serviceName));
        dropAuthority();
        QDBusConnection::disconnectFromBus(QString::fromLatin1(serverConnection));
        QDBusConnection::disconnectFromBus(QString::fromLatin1(clientConnection));
        QDBusConnection::disconnectFromBus(QString::fromLatin1(authorityConnection));
    }

    bool prepare()
    {
        const auto address = privateAddress();
        if (address.isEmpty() || !m_sandbox.isValid()
            || !m_sandbox.path().startsWith(QStringLiteral("/tmp/"))
            || !isPrivateDirectory(m_sandbox.path())
            || !createPrivateDirectory(m_sandbox.filePath(QStringLiteral("metadata")))
            || !createPrivateDirectory(m_sandbox.filePath(QStringLiteral("certificates"))))
            return false;
        m_server = QDBusConnection::connectToBus(address, QString::fromLatin1(serverConnection));
        m_client = QDBusConnection::connectToBus(address, QString::fromLatin1(clientConnection));
        m_authorityBus = QDBusConnection::connectToBus(address, QString::fromLatin1(authorityConnection));
        if (!m_server.isConnected() || !m_client.isConnected() || !m_authorityBus.isConnected())
            return false;
        m_clientName = m_client.baseService();
        m_serverName = m_server.baseService();
        if (!m_clientName.startsWith(QLatin1Char(':')) || !m_serverName.startsWith(QLatin1Char(':'))
            || m_clientName == m_serverName)
            return false;
        if (!m_authorityBus.registerVirtualObject(QString::fromLatin1(authorityPath), &m_authority)
            || !m_authorityBus.registerService(QString::fromLatin1(authorityName)))
            return false;
        m_authorityRegistered = true;
        return true;
    }

    bool serve(std::optional<uint> nitiUid = std::nullopt, SferaMachineKeys::Provider *keys = nullptr)
    {
        m_service = std::make_unique<MachineCertificateService>(
            m_server, MachineCatalog(metadataDirectory(), certificatesDirectory()),
            [this](const QJsonObject &record) { m_audit.append(record); }, nitiUid, keys);
        if (!m_service->registerObjects())
            return false;
        m_objectRegistered = true;
        return m_server.registerService(QString::fromLatin1(serviceName));
    }

    void dropAuthority()
    {
        if (!m_authorityRegistered)
            return;
        m_authorityBus.unregisterService(QString::fromLatin1(authorityName));
        m_authorityBus.unregisterObject(QString::fromLatin1(authorityPath));
        m_authorityRegistered = false;
    }

    // The catalog names directories that were never provisioned, so any path
    // that reaches it reports StorageUnavailable rather than Denied.
    void pointCatalogAtMissingDirectories()
    {
        m_metadataDirectory = m_sandbox.filePath(QStringLiteral("absent-metadata"));
        m_certificatesDirectory = m_sandbox.filePath(QStringLiteral("absent-certificates"));
    }

    QString path() const { return m_sandbox.path(); }
    QString metadataDirectory() const
    {
        return m_metadataDirectory.isEmpty() ? m_sandbox.filePath(QStringLiteral("metadata"))
                                             : m_metadataDirectory;
    }
    QString certificatesDirectory() const
    {
        return m_certificatesDirectory.isEmpty() ? m_sandbox.filePath(QStringLiteral("certificates"))
                                                 : m_certificatesDirectory;
    }
    QString clientName() const { return m_clientName; }
    QString serverName() const { return m_serverName; }
    QDBusConnection &server() { return m_server; }
    QDBusConnection &client() { return m_client; }
    Authority &authority() { return m_authority; }
    const QList<QJsonObject> &audit() const { return m_audit; }

    QDBusMessage call(const QString &method, const QVariantList &arguments = {},
                      bool interactive = false)
    {
        return callAt(QString::fromLatin1(servicePath), QString::fromLatin1(serviceInterface),
                      method, arguments, interactive);
    }

    QDBusMessage callAt(const QString &path, const QString &interface, const QString &method,
                        const QVariantList &arguments, bool interactive = false)
    {
        auto message = QDBusMessage::createMethodCall(QString::fromLatin1(serviceName), path,
                                                      interface, method);
        message.setArguments(arguments);
        message.setAutoStartService(false);
        if (interactive)
            message.setInteractiveAuthorizationAllowed(true);
        Invocation invocation(m_client, message);
        invocation.wait(callTimeoutMs + 2000);
        return invocation.reply();
    }

    QDBusMessage callNothing(const QString &path, const QString &interface, const QString &method)
    {
        return callAt(path, interface, method, {});
    }

    QDBusMessage listCertificates(const QString &after = QString(), uint limit = 128,
                                  bool interactive = false)
    {
        QVariantList arguments;
        arguments.append(after);
        arguments.append(limit);
        return call(QStringLiteral("ListCertificates"), arguments, interactive);
    }

    QDBusMessage getCertificate(const QString &id)
    {
        return call(QStringLiteral("GetCertificate"), {id});
    }

    QDBusMessage deleteCertificate(const QString &id)
    {
        return call(QStringLiteral("DeleteCertificate"), {id});
    }

    QDBusMessage importDescriptor(int fd)
    {
        // The constructor duplicates the descriptor; the caller keeps its own.
        const QVariant argument = QVariant::fromValue(QDBusUnixFileDescriptor(fd));
        return call(QStringLiteral("ImportCertificate"), {argument});
    }

    QDBusMessage importCertificate(const QString &name, const QByteArray &contents)
    {
        const auto path = m_sandbox.filePath(name);
        if (!writeFile(path, contents))
            return {};
        const int fd = openPath(path, O_RDONLY);
        if (fd < 0)
            return {};
        const auto close = qScopeGuard([&] { ::close(fd); });
        return importDescriptor(fd);
    }

    QList<QByteArray> catalogIdentifiers()
    {
        QList<QByteArray> ids;
        MachineCatalog(metadataDirectory(), certificatesDirectory()).list(QByteArray(), 128, ids);
        return ids;
    }

    QStringList storedCertificateFiles() const
    {
        return QDir(certificatesDirectory())
            .entryList(QDir::Files | QDir::Hidden | QDir::System, QDir::Name);
    }

    QStringList forbiddenAuditFragments(const QList<QByteArray> &certificates) const
    {
        QStringList fragments{
            m_sandbox.path(),
            QStringLiteral("/tmp"),
            QStringLiteral("catalog.sqlite3"),
            QStringLiteral(".der"),
        };
        for (const auto &der : certificates) {
            if (der.size() > 48) {
                fragments.append(QString::fromLatin1(der.mid(16, 32).toHex()));
                fragments.append(QString::fromLatin1(der.mid(16, 30).toBase64()));
            }
        }
        return fragments;
    }

private:
    QDBusConnection m_server;
    QDBusConnection m_client;
    QDBusConnection m_authorityBus;
    QTemporaryDir m_sandbox;
    Authority m_authority;
    std::unique_ptr<MachineCertificateService> m_service;
    QList<QJsonObject> m_audit;
    QString m_clientName;
    QString m_serverName;
    QString m_metadataDirectory;
    QString m_certificatesDirectory;
    bool m_authorityRegistered = false;
    bool m_objectRegistered = false;
};
}

class MachineServiceTest : public QObject {
    Q_OBJECT

private:
    bool expectSuccess(const QDBusMessage &reply, const char *signature, const char *what) const
    {
        if (reply.type() != QDBusMessage::ReplyMessage) {
            qWarning("%s did not succeed: %s %s", what, qPrintable(reply.errorName()),
                     qPrintable(reply.errorMessage()));
            return false;
        }
        if (reply.signature() != QLatin1String(signature)) {
            qWarning("%s replied with signature %s instead of %s", what,
                     qPrintable(reply.signature()), signature);
            return false;
        }
        return true;
    }

    bool expectError(const QDBusMessage &reply, const char *code, const char *what) const
    {
        if (reply.type() != QDBusMessage::ErrorMessage) {
            qWarning("%s was expected to fail with %s but replied with signature %s", what, code,
                     qPrintable(reply.signature()));
            return false;
        }
        const auto expected = QString::fromLatin1(errorPrefix) + QString::fromLatin1(code);
        if (reply.errorName() != expected) {
            qWarning("%s failed with %s instead of %s", what, qPrintable(reply.errorName()),
                     qPrintable(expected));
            return false;
        }
        if (reply.errorMessage().contains(QLatin1Char('/'))) {
            qWarning("%s exposed a path in its error text", what);
            return false;
        }
        return true;
    }

    bool hasAuthorityCheck(Fixture &fixture, const char *action, uint flags) const
    {
        for (const auto &check : fixture.authority().checks()) {
            if (check.action == QLatin1String(action) && check.flags == flags)
                return true;
        }
        return false;
    }

    // The subject must name this caller's unique bus name, which the service
    // takes from the verified message credentials rather than from arguments.
    bool checkAuthorityChecks(Fixture &fixture) const
    {
        return checkAuthorityChecks(fixture, fixture.clientName());
    }

    bool checkAuthorityChecks(Fixture &fixture, const QString &sender) const
    {
        if (!fixture.authority().unexpected().isEmpty()) {
            qWarning("the authority received an unexpected call: %s",
                     qPrintable(fixture.authority().unexpected().join(QLatin1Char(','))));
            return false;
        }
        for (const auto &check : fixture.authority().checks()) {
            if (check.signature != QLatin1String(authoritySignature)) {
                qWarning("CheckAuthorization was called with signature %s",
                         qPrintable(check.signature));
                return false;
            }
            if (!check.caller.startsWith(QLatin1Char(':'))
                || check.caller != fixture.serverName()) {
                qWarning("the authorization check came from %s instead of the service connection %s",
                         qPrintable(check.caller), qPrintable(fixture.serverName()));
                return false;
            }
            if (check.subjectKind != QLatin1String("system-bus-name")) {
                qWarning("subject kind is %s instead of system-bus-name",
                         qPrintable(check.subjectKind));
                return false;
            }
            if (check.subjectDetails.value(QStringLiteral("name")).toString() != sender) {
                qWarning("subject is not the verified unique sender %s", qPrintable(sender));
                return false;
            }
            if (check.action != QLatin1String(readAction)
                && check.action != QLatin1String(importAction)
                && check.action != QLatin1String(bindingAction)
                && check.action != QLatin1String(signAction)
                && check.action != QLatin1String(deleteAction)) {
                qWarning("unknown action %s", qPrintable(check.action));
                return false;
            }
            if (check.flags != 0 && check.flags != 1) {
                qWarning("unexpected authorization flags %u", check.flags);
                return false;
            }
            if (!check.details.isEmpty()) {
                qWarning("the authorization check carries unexpected details");
                return false;
            }
        }
        return true;
    }

    // A record names the action of the requested method, the verified caller and
    // its UID, an unset session id, the outcome the caller was given and, only
    // once the service confirmed it, the identifier. Nothing else crosses the
    // boundary, and a failure message never repeats what a record carried.
    bool expectAuditRecord(const Fixture &fixture, const QJsonObject &record, const char *action,
                           const QString &result, const QString &credentialId, const char *what,
                           const QList<QByteArray> &certificates, const QString &expectedSender) const
    {
        const QStringList allowedKeys{
            QStringLiteral("action"), QStringLiteral("uid"), QStringLiteral("sender"),
            QStringLiteral("result"), QStringLiteral("session_id"), QStringLiteral("credential_id"),
        };
        const QStringList requiredKeys{
            QStringLiteral("action"), QStringLiteral("uid"), QStringLiteral("sender"),
            QStringLiteral("result"), QStringLiteral("session_id"),
        };
        for (const auto &key : requiredKeys) {
            if (!record.contains(key)) {
                qWarning("the audit record of %s is missing a documented field", what);
                return false;
            }
        }
        for (const auto &key : record.keys()) {
            if (!allowedKeys.contains(key)) {
                qWarning("the audit record of %s carries a field outside the documented set", what);
                return false;
            }
        }
        const auto recordedAction = record.value(QStringLiteral("action"));
        if (!recordedAction.isString() || recordedAction.toString() != QString::fromLatin1(action)) {
            qWarning("the audit record of %s does not name the action of the requested method", what);
            return false;
        }
        const auto recordedResult = record.value(QStringLiteral("result"));
        if (!recordedResult.isString() || recordedResult.toString() != result) {
            qWarning("the audit record of %s does not report the outcome the caller received", what);
            return false;
        }
        const auto sender = record.value(QStringLiteral("sender"));
        if (!sender.isString() || sender.toString() != expectedSender) {
            qWarning("the audit record of %s does not name the verified caller", what);
            return false;
        }
        const auto uid = record.value(QStringLiteral("uid"));
        if (uid.isNull() || uid.isUndefined() || uid.isBool() || uid.isString() || uid.isArray()
            || uid.isObject() || uid.toDouble(-1) != static_cast<double>(::geteuid())) {
            qWarning("the audit record of %s does not carry the verified caller UID", what);
            return false;
        }
        if (!record.value(QStringLiteral("session_id")).isNull()) {
            qWarning("the audit record of %s reports a session id", what);
            return false;
        }
        if (credentialId.isEmpty()) {
            if (record.contains(QStringLiteral("credential_id"))) {
                qWarning("the audit record of %s carries an identifier nothing confirmed", what);
                return false;
            }
        } else {
            const auto confirmed = record.value(QStringLiteral("credential_id"));
            if (!confirmed.isString() || confirmed.toString() != credentialId) {
                qWarning("the audit record of %s does not carry the confirmed identifier", what);
                return false;
            }
        }
        const auto text = QString::fromUtf8(QJsonDocument(record).toJson(QJsonDocument::Compact));
        for (const auto &fragment : fixture.forbiddenAuditFragments(certificates)) {
            if (!fragment.isEmpty() && text.contains(fragment, Qt::CaseInsensitive)) {
                qWarning("the audit record of %s carries a path or certificate payload", what);
                return false;
            }
        }
        return true;
    }

    // Exactly one record per relevant call, already present when the caller holds
    // the reply: the expected outcome comes from that reply, not from the service.
    bool expectAudit(const Fixture &fixture, qsizetype before, const QDBusMessage &reply,
                     const char *action, const QString &credentialId, const char *what,
                     const QList<QByteArray> &certificates) const
    {
        const auto &audit = fixture.audit();
        if (audit.size() != before + 1) {
            qWarning("%s did not leave exactly one audit record", what);
            return false;
        }
        QString result = QStringLiteral("Success");
        if (reply.type() == QDBusMessage::ErrorMessage) {
            const auto name = reply.errorName();
            const auto prefix = QString::fromLatin1(errorPrefix);
            if (!name.startsWith(prefix) || name.size() == prefix.size()) {
                qWarning("%s failed outside the Sfera error contract", what);
                return false;
            }
            result = name.mid(prefix.size());
        } else if (reply.type() != QDBusMessage::ReplyMessage) {
            qWarning("%s received no reply", what);
            return false;
        }
        return expectAuditRecord(fixture, audit.last(), action, result, credentialId, what,
                                 certificates, fixture.clientName());
    }

    bool expectAudit(const Fixture &fixture, qsizetype before, const QDBusMessage &reply,
                     const char *action, const QString &credentialId, const char *what) const
    {
        return expectAudit(fixture, before, reply, action, credentialId, what, {caDer, clientDer});
    }

    bool expectNoAudit(Fixture &fixture, qsizetype audited, qsizetype authorized,
                       const QDBusMessage &reply, const char *what) const
    {
        if (reply.type() != QDBusMessage::ErrorMessage
            || reply.errorName().startsWith(QLatin1String(errorPrefix))) {
            qWarning("%s was not refused as an endpoint outside this interface", what);
            return false;
        }
        if (fixture.audit().size() != audited) {
            qWarning("%s left an audit record", what);
            return false;
        }
        if (fixture.authority().checks().size() != authorized
            || !fixture.authority().unexpected().isEmpty()) {
            qWarning("%s reached the authorization boundary", what);
            return false;
        }
        return true;
    }

    QByteArray caPem;
    QByteArray clientPem;
    QByteArray caDer;
    QByteArray clientDer;
    QByteArray caId;
    QByteArray clientId;

private slots:
    void initTestCase()
    {
        qDBusRegisterMetaType<QDBusUnixFileDescriptor>();
        caPem = readFixture(QStringLiteral("ca.pem"));
        clientPem = readFixture(QStringLiteral("client.pem"));
        QVERIFY(!caPem.isEmpty());
        QVERIFY(!clientPem.isEmpty());
        caDer = derFromPem(caPem);
        clientDer = derFromPem(clientPem);
        QVERIFY(!caDer.isEmpty());
        QVERIFY(!clientDer.isEmpty());
        caId = catalogId(caDer);
        clientId = catalogId(clientDer);
        QVERIFY(caId != clientId);
        QVERIFY(!privateAddress().isEmpty());
    }

    void machineKeysRequireBothServiceOwnerAndUid()
    {
        for (bool rightUid : {false, true}) {
            Fixture fixture(QStringLiteral("keys-identity"));
            QVERIFY(fixture.prepare());
            QVERIFY(fixture.serve(rightUid ? ::getuid() : ::getuid() + 1));
            auto &owner = rightUid ? fixture.server() : fixture.client();
            QVERIFY(owner.registerService("org.niti.v1"));
            const auto release = qScopeGuard([&] { owner.unregisterService("org.niti.v1"); });
            const auto id = QString::fromLatin1(clientId);
            auto reply = fixture.callAt(keysPath, keysInterface, "GetBinding", {id}, true);
            QVERIFY(expectError(reply, "Denied", "foreign binding lookup"));
            reply = fixture.callAt(keysPath, keysInterface, "Sign",
                                   {id, "rsa-pkcs1-sha256", QByteArray("challenge")}, true);
            QVERIFY(expectError(reply, "Denied", "foreign signer"));
            QCOMPARE(fixture.audit().size(), 2);
            for (const auto &row : fixture.audit()) {
                QCOMPARE(row.value("result").toString(), "Denied");
                QVERIFY(!row.contains("credential_id"));
            }
        }
    }

    void machineKeysNeverPromptOrInferBindingFromImport()
    {
        Fixture fixture(QStringLiteral("keys-unbound"));
        QVERIFY(fixture.prepare());
        QVERIFY(fixture.serve(::getuid()));
        QByteArray imported;
        MachineCatalog catalog(fixture.metadataDirectory(), fixture.certificatesDirectory());
        QCOMPARE(catalog.importCertificate(clientPem, imported), MachineCatalog::Error::None);
        const auto id = QString::fromLatin1(imported);
        QVERIFY(fixture.client().registerService("org.niti.v1"));
        const auto release = qScopeGuard([&] { fixture.client().unregisterService("org.niti.v1"); });
        auto reply = fixture.call("GetCertificate", {id}, true);
        QVERIFY(expectSuccess(reply, "ay", "Niti read"));
        QCOMPARE(reply.arguments().first().toByteArray(), clientDer);
        reply = fixture.callAt(keysPath, keysInterface, "GetBinding", {id}, true);
        QVERIFY(expectError(reply, "NotBound", "import without binding"));
        const QVariantList args{id, "rsa-pkcs1-sha256", QByteArray("challenge")};
        fixture.authority().setDecision(Authority::Decision::Deny);
        reply = fixture.callAt(keysPath, keysInterface, "Sign", args, true);
        QVERIFY(expectError(reply, "Denied", "read is not sign authority"));
        fixture.authority().setDecision(Authority::Decision::Allow);
        reply = fixture.callAt(keysPath, keysInterface, "Sign", args, true);
        QVERIFY(expectError(reply, "NotBound", "sign without binding"));
        reply = fixture.callAt(keysPath, keysInterface, "GetBinding", {QString::fromLatin1(caId)});
        QVERIFY(expectError(reply, "NotFound", "absent certificate"));
        QVERIFY(checkAuthorityChecks(fixture));
        QVERIFY(hasAuthorityCheck(fixture, readAction, 0));
        QVERIFY(hasAuthorityCheck(fixture, bindingAction, 0));
        QVERIFY(hasAuthorityCheck(fixture, signAction, 0));
        for (const auto &check : fixture.authority().checks())
            QCOMPARE(check.flags, 0u);
    }

    void persistentBindingRequiresAdministratorAndUniqueObject()
    {
        using namespace SferaMachineKeys;
        Fixture fixture("token");
        QVERIFY(fixture.prepare());
        const auto metadata = fixture.metadataDirectory();
        MachineCatalog catalog(metadata, fixture.certificatesDirectory());
        const auto der = TestToken::certificate();
        QByteArray id;
        QCOMPARE(catalog.importCertificate(der, id), MachineCatalog::Error::None);
        const auto path = bindingPath(metadata, id);
        std::unique_ptr<Binding> binding;
        Pkcs11Provider provider(metadata, TestToken::module());
        QVERIFY(provision(metadata, id, "../other.so"));
        QCOMPARE(provider.resolve(id, binding), Error::Failed);
        QVERIFY(provision(metadata, id));
        if (::getuid() != 0) {
            Pkcs11Provider production(metadata);
            QCOMPARE(production.resolve(id, binding), Error::StorageUnavailable);
        }
        QVERIFY(::chmod(QFile::encodeName(path).constData(), 0660) == 0);
        QCOMPARE(provider.resolve(id, binding), Error::StorageUnavailable);
        QVERIFY(provision(metadata, id));
        TestToken::available = false;
        const auto reset = qScopeGuard([] {
            TestToken::available = true;
            TestToken::duplicate = TestToken::extractable = false;
        });
        QCOMPARE(provider.resolve(id, binding), Error::ProviderUnavailable);
        TestToken::available = true;
        TestToken::extractable = true;
        QCOMPARE(provider.resolve(id, binding), Error::ProviderUnavailable);
        TestToken::extractable = false;
        TestToken::duplicate = true;
        QCOMPARE(provider.resolve(id, binding), Error::Failed);
        TestToken::duplicate = false;
        QCOMPARE(provider.resolve(id, binding), Error::None);
        std::unique_ptr<Binding> competing;
        QCOMPARE(provider.resolve(id, competing), Error::Busy);
        binding.reset();
        QVERIFY(fixture.serve(::getuid(), &provider));
        QVERIFY(fixture.client().registerService("org.niti.v1"));
        const auto release = qScopeGuard([&] { fixture.client().unregisterService("org.niti.v1"); });
        const auto certId = QString::fromLatin1(id);
        const auto reply = fixture.callAt(keysPath, keysInterface, "Sign",
                                          {certId, "rsa-pkcs1-sha256", QByteArray("challenge")});
        QVERIFY(expectSuccess(reply, "ay", "persistent binding"));
        QVERIFY(expectSuccess(fixture.deleteCertificate(certId), "", "revoke with certificate"));
        QCOMPARE(catalog.importCertificate(der, id), MachineCatalog::Error::None);
        Pkcs11Provider reopened(metadata, TestToken::module());
        QCOMPARE(reopened.resolve(id, binding), Error::NotBound);
    }

    void checksMachineSignatureAndInvalidatesOnDeletion()
    {
        for (bool rsa : {false, true}) {
            FixtureProvider provider;
            const auto der = provider.generate(rsa);
            QVERIFY(!der.isEmpty());
            Fixture fixture(QStringLiteral("sign"));
            QVERIFY(fixture.prepare());
            QVERIFY(fixture.serve(::getuid(), &provider));
            MachineCatalog catalog(fixture.metadataDirectory(), fixture.certificatesDirectory());
            QByteArray imported;
            QCOMPARE(catalog.importCertificate(der, imported), MachineCatalog::Error::None);
            const auto id = QString::fromLatin1(imported);
            QVERIFY(fixture.client().registerService("org.niti.v1"));
            const auto release = qScopeGuard([&] { fixture.client().unregisterService("org.niti.v1"); });
            auto reply = fixture.getCertificate(id);
            QVERIFY(expectSuccess(reply, "ay", "machine certificate"));
            const auto cert = SferaCertificate::decodeCertificate(reply.arguments().first().toByteArray());
            QVERIFY(cert);
            const QString scheme = rsa ? "rsa-pkcs1-sha256" : "ecdsa-sha256";
            reply = fixture.callAt(keysPath, keysInterface, "GetBinding", {id});
            QVERIFY(expectSuccess(reply, "as", "binding"));
            QCOMPARE(reply.arguments().first().toStringList(), QStringList{scheme});
            const QByteArray message("machine challenge");
            auto sign = [&] { return fixture.callAt(keysPath, keysInterface, "Sign", {id, scheme, message}); };
            reply = sign();
            QVERIFY(expectSuccess(reply, "ay", "machine signature"));
            const auto signature = reply.arguments().first().toByteArray();
            std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
            QVERIFY(ctx);
            QCOMPARE(EVP_DigestVerifyInit(ctx.get(), nullptr, EVP_sha256(), nullptr, X509_get0_pubkey(cert.get())), 1);
            QCOMPARE(EVP_DigestVerifyUpdate(ctx.get(), message.constData(), message.size()), 1);
            QCOMPARE(EVP_DigestVerifyFinal(ctx.get(), reinterpret_cast<const unsigned char *>(signature.constData()),
                                          signature.size()), 1);
            QVERIFY(expectAudit(fixture, 2, reply, signAction, id, "machine signature"));
            provider.corrupt = true;
            QVERIFY(expectError(sign(), "Failed", "corrupted signature"));
            provider.corrupt = false;
            provider.available = false;
            QVERIFY(expectError(sign(), "ProviderUnavailable", "missing provider"));
            provider.available = true;
            QVERIFY(expectError(fixture.callAt(keysPath, keysInterface, "Sign", {id, "unknown", message}),
                                "UnsupportedScheme", "unknown scheme"));
            QVERIFY(expectSuccess(fixture.deleteCertificate(id), "", "delete bound certificate"));
            QVERIFY(expectError(sign(), "NotFound", "removed certificate"));
            QCOMPARE(catalog.importCertificate(der, imported), MachineCatalog::Error::None);
            QVERIFY(expectError(sign(), "NotBound", "reimport cannot restore binding"));
        }
    }

    void onlyAcceptsTheSuppliedPrivateBus()
    {
        const auto savedAddress = qgetenv("DBUS_SYSTEM_BUS_ADDRESS");
        const auto savedDirectory = qgetenv("SFERA_MACHINE_TEST_DIR");
        const auto restore = qScopeGuard([&] {
            qputenv("DBUS_SYSTEM_BUS_ADDRESS", savedAddress);
            qputenv("SFERA_MACHINE_TEST_DIR", savedDirectory);
        });

        qputenv("DBUS_SYSTEM_BUS_ADDRESS", "unix:path=/run/dbus/system_bus_socket");
        QVERIFY(privateAddress().isEmpty());

        const auto directory = qgetenv("SFERA_MACHINE_TEST_DIR");
        qputenv("DBUS_SYSTEM_BUS_ADDRESS",
                QByteArrayLiteral("unix:path=") + directory + QByteArrayLiteral("/other"));
        QVERIFY(privateAddress().isEmpty());

        qputenv("DBUS_SYSTEM_BUS_ADDRESS",
                QByteArrayLiteral("unix:path=") + directory + QByteArrayLiteral("/bus,guid=zz"));
        QVERIFY(privateAddress().isEmpty());

        qputenv("DBUS_SYSTEM_BUS_ADDRESS",
                QByteArrayLiteral("unix:path=") + directory + QByteArrayLiteral("/bus"));
        QVERIFY(!privateAddress().isEmpty());
    }

    void servesFixedNamesPathsAndSignatures()
    {
        Fixture fixture(QStringLiteral("names"));
        QVERIFY(fixture.prepare());
        QVERIFY(fixture.serve());

        QVERIFY(fixture.server().interface());
        const auto owner = fixture.server().interface()->serviceOwner(
            QString::fromLatin1(serviceName));
        QVERIFY(owner.isValid());
        QCOMPARE(owner.value(), fixture.serverName());

        qsizetype audited = fixture.audit().size();
        auto reply = fixture.listCertificates();
        QVERIFY(expectSuccess(reply, "as", "ListCertificates on an empty catalog"));
        QVERIFY(reply.arguments().value(0).toStringList().isEmpty());
        QVERIFY(expectAudit(fixture, audited, reply, readAction, QString(),
                            "ListCertificates on an empty catalog"));
        audited = fixture.audit().size();

        reply = fixture.importCertificate(QStringLiteral("certificate.pem"), clientPem);
        QVERIFY(expectSuccess(reply, "s", "ImportCertificate"));
        QCOMPARE(reply.arguments().value(0).toString(), QString::fromLatin1(clientId));
        QVERIFY(expectAudit(fixture, audited, reply, importAction, QString::fromLatin1(clientId),
                            "ImportCertificate"));
        audited = fixture.audit().size();

        const auto signAuthorized = fixture.authority().checks().size();
        const auto signCall = fixture.call(QStringLiteral("Sign"),
                                           QVariantList{QString::fromLatin1(clientId), clientDer});
        QVERIFY(expectNoAudit(fixture, audited, signAuthorized, signCall,
                              "a call of an unknown member"));
        QCOMPARE(signCall.errorName(),
                 QStringLiteral("org.freedesktop.DBus.Error.UnknownMethod"));

        reply = fixture.getCertificate(QString::fromLatin1(clientId));
        QVERIFY(expectSuccess(reply, "ay", "GetCertificate"));
        QCOMPARE(reply.arguments().value(0).toByteArray(), clientDer);
        QVERIFY(expectAudit(fixture, audited, reply, readAction, QString::fromLatin1(clientId),
                            "GetCertificate"));
        audited = fixture.audit().size();

        reply = fixture.deleteCertificate(QString::fromLatin1(clientId));
        QVERIFY(expectSuccess(reply, "", "DeleteCertificate"));
        QVERIFY(reply.arguments().isEmpty());
        QVERIFY(expectAudit(fixture, audited, reply, deleteAction, QString::fromLatin1(clientId),
                            "DeleteCertificate"));
        audited = fixture.audit().size();

        // The personal interface and a neighbouring path belong to no slice of
        // this service: they are D-Bus errors, never empty successful replies,
        // and neither reaches the authorization or the audit boundary.
        const auto authorized = fixture.authority().checks().size();
        const auto personal = fixture.callNothing(QString::fromLatin1(servicePath),
                                                  QString::fromLatin1(personalInterface),
                                                  QStringLiteral("List"));
        QVERIFY(expectNoAudit(fixture, audited, authorized, personal,
                              "a call on the personal interface"));
        const auto otherPath = fixture.callAt(QStringLiteral("/ru/medusa/sfera/Absent"),
                                              QString::fromLatin1(serviceInterface),
                                              QStringLiteral("ListCertificates"),
                                              QVariantList{QString(), QVariant(128u)});
        QVERIFY(expectNoAudit(fixture, audited, authorized, otherPath,
                              "a call on a neighbouring path"));

        QCOMPARE(int(fixture.audit().size()), 4);
        QCOMPARE(int(fixture.authority().checks().size()), 4);
        QVERIFY(checkAuthorityChecks(fixture));
    }

    void deniesBeforeTouchingUnprovisionedCatalog()
    {
        Fixture fixture(QStringLiteral("denied-unprovisioned"));
        QVERIFY(fixture.prepare());
        fixture.pointCatalogAtMissingDirectories();
        QVERIFY(fixture.serve());
        fixture.authority().setDecision(Authority::Decision::Deny);

        const int descriptor = openPath(fixture.path(), O_RDONLY | O_DIRECTORY);
        QVERIFY(descriptor >= 0);
        const auto close = qScopeGuard([&] { ::close(descriptor); });

        qsizetype audited = fixture.audit().size();
        auto reply = fixture.listCertificates();
        QVERIFY(expectError(reply, "Denied", "denied ListCertificates"));
        QVERIFY(expectAudit(fixture, audited, reply, readAction, QString(),
                            "denied ListCertificates"));
        audited = fixture.audit().size();
        reply = fixture.getCertificate(QString::fromLatin1(clientId));
        QVERIFY(expectError(reply, "Denied", "denied GetCertificate"));
        QVERIFY(expectAudit(fixture, audited, reply, readAction, QString(),
                            "denied GetCertificate"));
        audited = fixture.audit().size();
        reply = fixture.deleteCertificate(QString::fromLatin1(clientId));
        QVERIFY(expectError(reply, "Denied", "denied DeleteCertificate"));
        QVERIFY(expectAudit(fixture, audited, reply, deleteAction, QString(),
                            "denied DeleteCertificate"));
        audited = fixture.audit().size();
        reply = fixture.importDescriptor(descriptor);
        QVERIFY(expectError(reply, "Denied", "denied ImportCertificate"));
        QVERIFY(expectAudit(fixture, audited, reply, importAction, QString(),
                            "denied ImportCertificate"));

        QVERIFY(!QFileInfo::exists(fixture.metadataDirectory()));
        QVERIFY(!QFileInfo::exists(fixture.certificatesDirectory()));
        QCOMPARE(int(fixture.audit().size()), 4);

        // Authorization comes first: with it granted, the same call reaches the
        // unprovisioned catalog and reports it as unavailable.
        fixture.authority().setDecision(Authority::Decision::Allow);
        audited = fixture.audit().size();
        reply = fixture.listCertificates();
        QVERIFY(expectError(reply, "StorageUnavailable", "ListCertificates without a catalog"));
        QVERIFY(expectAudit(fixture, audited, reply, readAction, QString(),
                            "ListCertificates without a catalog"));
        QVERIFY(!QFileInfo::exists(fixture.metadataDirectory()));
        QVERIFY(!QFileInfo::exists(fixture.certificatesDirectory()));
    }

    void mapsEachMethodToItsActionAndInteractivity()
    {
        Fixture fixture(QStringLiteral("actions"));
        QVERIFY(fixture.prepare());
        QVERIFY(fixture.serve());

        qsizetype audited = fixture.audit().size();
        auto reply = fixture.listCertificates();
        QVERIFY(expectSuccess(reply, "as", "ListCertificates"));
        QVERIFY(expectAudit(fixture, audited, reply, readAction, QString(), "ListCertificates"));
        audited = fixture.audit().size();
        reply = fixture.listCertificates(QString(), 128, true);
        QVERIFY(expectSuccess(reply, "as", "interactive ListCertificates"));
        QVERIFY(expectAudit(fixture, audited, reply, readAction, QString(),
                            "interactive ListCertificates"));
        audited = fixture.audit().size();
        reply = fixture.importCertificate(QStringLiteral("client.pem"), clientPem);
        QVERIFY(expectSuccess(reply, "s", "ImportCertificate"));
        QVERIFY(expectAudit(fixture, audited, reply, importAction, QString::fromLatin1(clientId),
                            "ImportCertificate"));
        audited = fixture.audit().size();
        reply = fixture.getCertificate(QString::fromLatin1(clientId));
        QVERIFY(expectSuccess(reply, "ay", "GetCertificate"));
        QVERIFY(expectAudit(fixture, audited, reply, readAction, QString::fromLatin1(clientId),
                            "GetCertificate"));
        audited = fixture.audit().size();
        reply = fixture.deleteCertificate(QString::fromLatin1(clientId));
        QVERIFY(expectSuccess(reply, "", "DeleteCertificate"));
        QVERIFY(expectAudit(fixture, audited, reply, deleteAction, QString::fromLatin1(clientId),
                            "DeleteCertificate"));

        QCOMPARE(int(fixture.authority().checks().size()), 5);
        QVERIFY(checkAuthorityChecks(fixture));
        QVERIFY(hasAuthorityCheck(fixture, readAction, 0));
        QVERIFY(hasAuthorityCheck(fixture, readAction, 1));
        QVERIFY(hasAuthorityCheck(fixture, importAction, 0));
        QVERIFY(hasAuthorityCheck(fixture, deleteAction, 0));
        // Only the interactive call may request interactivity.
        uint interactiveChecks = 0;
        for (const auto &check : fixture.authority().checks())
            interactiveChecks += check.flags == 1 ? 1 : 0;
        QCOMPARE(interactiveChecks, 1u);
        // Reading maps to machine.read, never to machine.import or delete.
        int readChecks = 0;
        for (const auto &check : fixture.authority().checks())
            readChecks += check.action == QLatin1String(readAction) ? 1 : 0;
        QCOMPARE(readChecks, 3);

        QCOMPARE(int(fixture.audit().size()), 5);
    }

    void refusesRefusingMalformedAndAbsentAuthority()
    {
        Fixture fixture(QStringLiteral("authority-states"));
        QVERIFY(fixture.prepare());
        QVERIFY(fixture.serve());

        // A refusing, failing, malformed or absent authority is one denial each:
        // the outcome is the caller's, and no identifier was ever confirmed.
        qsizetype audited = fixture.audit().size();
        fixture.authority().setDecision(Authority::Decision::Deny);
        auto reply = fixture.importCertificate(QStringLiteral("denied.pem"), clientPem);
        QVERIFY(expectError(reply, "Denied", "ImportCertificate with a refusing authority"));
        QVERIFY(expectAudit(fixture, audited, reply, importAction, QString(),
                            "ImportCertificate with a refusing authority"));
        audited = fixture.audit().size();

        fixture.authority().setDecision(Authority::Decision::Failure);
        reply = fixture.listCertificates();
        QVERIFY(expectError(reply, "Denied", "ListCertificates with a failing authority"));
        QVERIFY(expectAudit(fixture, audited, reply, readAction, QString(),
                            "ListCertificates with a failing authority"));
        audited = fixture.audit().size();

        fixture.authority().setDecision(Authority::Decision::Malformed);
        reply = fixture.getCertificate(QString::fromLatin1(clientId));
        QVERIFY(expectError(reply, "Denied", "GetCertificate with a malformed authority reply"));
        QVERIFY(expectAudit(fixture, audited, reply, readAction, QString(),
                            "GetCertificate with a malformed authority reply"));
        audited = fixture.audit().size();

        fixture.authority().setDecision(Authority::Decision::Allow);
        fixture.dropAuthority();
        reply = fixture.deleteCertificate(QString::fromLatin1(clientId));
        QVERIFY(expectError(reply, "Denied", "DeleteCertificate without an authority"));
        QVERIFY(expectAudit(fixture, audited, reply, deleteAction, QString(),
                            "DeleteCertificate without an authority"));

        QVERIFY(fixture.storedCertificateFiles().isEmpty());
        QVERIFY(!QFileInfo::exists(fixture.metadataDirectory() + QStringLiteral("/catalog.sqlite3")));
        QCOMPARE(int(fixture.audit().size()), 4);
    }

    void panelChangesCatalogOnlyAfterConfirmationAndAuthorization()
    {
        Fixture fixture(QStringLiteral("panel"));
        QVERIFY(fixture.prepare());
        QVERIFY(fixture.serve());
        const auto sender = QDBusConnection::systemBus().baseService();
        QVERIFY(sender.startsWith(QLatin1Char(':')) && sender != fixture.clientName());
        const MachineCatalog catalog(fixture.metadataDirectory(), fixture.certificatesDirectory());
        const auto id = QString::fromLatin1(clientId);
        Tab tab;

        // Each completed action on the same connection also accounts for any
        // calls sent by an earlier cancelled dialog.
        qsizetype calls = 0;
        const auto completed = [&](const char *action, const QString &result, const QString &confirmed = {}) {
            ++calls;
            const auto &checks = fixture.authority().checks();
            return checks.size() == calls && fixture.audit().size() == calls
                && checks.last().action == QLatin1String(action) && checks.last().flags == 1
                && expectAuditRecord(fixture, fixture.audit().last(), action, result, confirmed,
                                     action, {clientDer}, sender);
        };

        QVERIFY(tab.chooseFile(false));
        fixture.authority().setDecision(Authority::Decision::Deny);
        QVERIFY(tab.chooseFile(true));
        QTRY_VERIFY(tab.shows("denied"));
        QVERIFY(completed(importAction, "Denied"));
        QList<QByteArray> ids;
        QCOMPARE(catalog.list({}, 128, ids), MachineCatalog::Error::None);
        QVERIFY(ids.isEmpty());

        fixture.authority().setDecision(Authority::Decision::Allow);
        QVERIFY(tab.chooseFile(true));
        QTRY_VERIFY(tab.shows(id));
        QVERIFY(completed(importAction, "Success", id));
        tab.first->click();
        QTRY_COMPARE(tab.ids->count(), 1);
        QCOMPARE(tab.ids->item(0)->text(), id);
        QVERIFY(completed(readAction, "Success"));

        tab.ids->setCurrentRow(0);
        auto *box = tab.askToDelete();
        QVERIFY(box);
        box->button(QMessageBox::Cancel)->click();
        fixture.authority().setDecision(Authority::Decision::Deny);
        QVERIFY(tab.confirmDeletion(id));
        QTRY_VERIFY(tab.shows("denied"));
        QVERIFY(completed(deleteAction, "Denied"));
        QByteArray der;
        QCOMPARE(catalog.get(clientId, der), MachineCatalog::Error::None);
        QCOMPARE(der, clientDer);

        fixture.authority().setDecision(Authority::Decision::Allow);
        QVERIFY(tab.confirmDeletion(id));
        QTRY_VERIFY(tab.shows("deleted"));
        QVERIFY(completed(deleteAction, "Success", id));
        tab.first->click();
        QTRY_VERIFY(tab.shows("empty"));
        QCOMPARE(tab.ids->count(), 0);
        QVERIFY(completed(readAction, "Success"));
        QCOMPARE(catalog.get(clientId, der), MachineCatalog::Error::NotFound);
        QVERIFY(checkAuthorityChecks(fixture, sender));
    }

    void authorizedImportReadsBackAndKeepsOneIdentifier()
    {
        Fixture fixture(QStringLiteral("import"));
        QVERIFY(fixture.prepare());
        QVERIFY(fixture.serve());

        qsizetype audited = fixture.audit().size();
        auto reply = fixture.importCertificate(QStringLiteral("client.pem"), clientPem);
        QVERIFY(expectSuccess(reply, "s", "ImportCertificate from PEM"));
        QCOMPARE(reply.arguments().value(0).toString(), QString::fromLatin1(clientId));
        QVERIFY(expectAudit(fixture, audited, reply, importAction, QString::fromLatin1(clientId),
                            "ImportCertificate from PEM"));
        audited = fixture.audit().size();

        // The same certificate as DER is the same record, not a second one.
        reply = fixture.importCertificate(QStringLiteral("client.der"), clientDer);
        QVERIFY(expectSuccess(reply, "s", "ImportCertificate from DER"));
        QCOMPARE(reply.arguments().value(0).toString(), QString::fromLatin1(clientId));
        // A repeated import without a change is still Success, and it still
        // names the identifier the service confirmed for it.
        QVERIFY(expectAudit(fixture, audited, reply, importAction, QString::fromLatin1(clientId),
                            "ImportCertificate from DER"));
        audited = fixture.audit().size();

        // Whitespace around the PEM block is allowed.
        reply = fixture.importCertificate(QStringLiteral("padded.pem"),
                                          QByteArrayLiteral("\n ") + clientPem + QByteArrayLiteral(" \n"));
        QVERIFY(expectSuccess(reply, "s", "ImportCertificate with surrounding whitespace"));
        QCOMPARE(reply.arguments().value(0).toString(), QString::fromLatin1(clientId));
        QVERIFY(expectAudit(fixture, audited, reply, importAction, QString::fromLatin1(clientId),
                            "ImportCertificate with surrounding whitespace"));
        audited = fixture.audit().size();

        reply = fixture.getCertificate(QString::fromLatin1(clientId));
        QVERIFY(expectSuccess(reply, "ay", "GetCertificate"));
        QCOMPARE(reply.arguments().value(0).toByteArray(), clientDer);
        QVERIFY(expectAudit(fixture, audited, reply, readAction, QString::fromLatin1(clientId),
                            "GetCertificate"));
        audited = fixture.audit().size();

        reply = fixture.listCertificates();
        QVERIFY(expectSuccess(reply, "as", "ListCertificates"));
        QCOMPARE(reply.arguments().value(0).toStringList(),
                 QStringList{QString::fromLatin1(clientId)});
        // A page confirms no single identifier, so its record carries none.
        QVERIFY(expectAudit(fixture, audited, reply, readAction, QString(), "ListCertificates"));
        audited = fixture.audit().size();

        reply = fixture.listCertificates(QString::fromLatin1(clientId));
        QVERIFY(expectSuccess(reply, "as", "ListCertificates after the last identifier"));
        QVERIFY(reply.arguments().value(0).toStringList().isEmpty());
        QVERIFY(expectAudit(fixture, audited, reply, readAction, QString(),
                            "ListCertificates after the last identifier"));

        QCOMPARE(fixture.catalogIdentifiers(), QList<QByteArray>{clientId});
        // One canonical file is stored; neither input name is kept.
        QCOMPARE(int(fixture.storedCertificateFiles().size()), 1);
        QVERIFY(!fixture.storedCertificateFiles().contains(QStringLiteral("client.pem")));
        QVERIFY(!fixture.storedCertificateFiles().contains(QStringLiteral("client.der")));
        QVERIFY(!fixture.storedCertificateFiles().contains(QStringLiteral("padded.pem")));

        QCOMPARE(int(fixture.audit().size()), 6);
        QVERIFY(checkAuthorityChecks(fixture));
    }

    void readsRegularDescriptorFromZeroWithoutMovingOffset()
    {
        Fixture fixture(QStringLiteral("offset"));
        QVERIFY(fixture.prepare());
        QVERIFY(fixture.serve());

        const auto path = fixture.path() + QStringLiteral("/offset.pem");
        QVERIFY(writeFile(path, clientPem));
        const int descriptor = openPath(path, O_RDONLY);
        QVERIFY(descriptor >= 0);
        const auto close = qScopeGuard([&] { ::close(descriptor); });
        QVERIFY(::lseek(descriptor, 3, SEEK_SET) == 3);

        qsizetype audited = fixture.audit().size();
        const auto reply = fixture.importDescriptor(descriptor);
        QVERIFY(expectSuccess(reply, "s", "ImportCertificate from a shifted descriptor"));
        QCOMPARE(reply.arguments().value(0).toString(), QString::fromLatin1(clientId));
        QVERIFY(expectAudit(fixture, audited, reply, importAction, QString::fromLatin1(clientId),
                            "ImportCertificate from a shifted descriptor"));
        audited = fixture.audit().size();
        // The service read from offset zero, which is why the caller's shared
        // file description still points where it did.
        QVERIFY(::lseek(descriptor, 0, SEEK_CUR) == 3);

        const auto fetched = fixture.getCertificate(QString::fromLatin1(clientId));
        QVERIFY(expectSuccess(fetched, "ay", "GetCertificate"));
        QCOMPARE(fetched.arguments().value(0).toByteArray(), clientDer);
        QVERIFY(expectAudit(fixture, audited, fetched, readAction, QString::fromLatin1(clientId),
                            "GetCertificate after a shifted descriptor"));
        QVERIFY(!fixture.storedCertificateFiles().contains(QStringLiteral("offset.pem")));
    }

    void rejectsUnsuitableDescriptors()
    {
        Fixture fixture(QStringLiteral("descriptors"));
        QVERIFY(fixture.prepare());
        QVERIFY(fixture.serve());

        const int directory = openPath(fixture.path(), O_RDONLY | O_DIRECTORY);
        QVERIFY(directory >= 0);
        const auto closeDirectory = qScopeGuard([&] { ::close(directory); });
        qsizetype audited = fixture.audit().size();
        auto reply = fixture.importDescriptor(directory);
        QVERIFY(expectError(reply, "InvalidInput", "ImportCertificate from a directory"));
        QVERIFY(expectAudit(fixture, audited, reply, importAction, QString(),
                            "ImportCertificate from a directory"));
        audited = fixture.audit().size();

        const auto fifoPath = fixture.path() + QStringLiteral("/fifo");
        QCOMPARE(::mkfifo(QFile::encodeName(fifoPath).constData(), 0600), 0);
        const int fifo = openPath(fifoPath, O_RDONLY | O_NONBLOCK);
        QVERIFY(fifo >= 0);
        const auto closeFifo = qScopeGuard([&] { ::close(fifo); });
        reply = fixture.importDescriptor(fifo);
        QVERIFY(expectError(reply, "InvalidInput", "ImportCertificate from a FIFO"));
        QVERIFY(expectAudit(fixture, audited, reply, importAction, QString(),
                            "ImportCertificate from a FIFO"));
        audited = fixture.audit().size();

        const auto writeOnlyPath = fixture.path() + QStringLiteral("/write-only.pem");
        QVERIFY(writeFile(writeOnlyPath, clientPem));
        const int writeOnly = openPath(writeOnlyPath, O_WRONLY);
        QVERIFY(writeOnly >= 0);
        const auto closeWriteOnly = qScopeGuard([&] { ::close(writeOnly); });
        reply = fixture.importDescriptor(writeOnly);
        QVERIFY(expectError(reply, "InvalidInput",
                            "ImportCertificate from a write-only descriptor"));
        QVERIFY(expectAudit(fixture, audited, reply, importAction, QString(),
                            "ImportCertificate from a write-only descriptor"));
        audited = fixture.audit().size();

        const auto oversizedPath = fixture.path() + QStringLiteral("/oversized.bin");
        const int oversized = openPath(oversizedPath, O_RDWR | O_CREAT);
        QVERIFY(oversized >= 0);
        const auto closeOversized = qScopeGuard([&] { ::close(oversized); });
        QCOMPARE(::ftruncate(oversized, maxImportSize + 1), 0);
        reply = fixture.importDescriptor(oversized);
        QVERIFY(expectError(reply, "InvalidInput", "ImportCertificate over the 16 MiB limit"));
        QVERIFY(expectAudit(fixture, audited, reply, importAction, QString(),
                            "ImportCertificate over the 16 MiB limit"));
        audited = fixture.audit().size();

        // Access mode 3 is Linux's reserved metadata-only mode: the descriptor
        // opens, but no read is possible, which is invalid input rather than a
        // storage failure.
        const auto metadataPath = fixture.path() + QStringLiteral("/metadata-only.pem");
        QVERIFY(writeFile(metadataPath, clientPem));
        const int metadataOnly = openPath(metadataPath, O_ACCMODE | O_NONBLOCK);
        QVERIFY(metadataOnly >= 0);
        const auto closeMetadataOnly = qScopeGuard([&] { ::close(metadataOnly); });
        QCOMPARE((::fcntl(metadataOnly, F_GETFL) & O_ACCMODE), O_ACCMODE);
        char byte = 0;
        QVERIFY(::read(metadataOnly, &byte, 1) == -1);
        QCOMPARE(errno, EBADF);
        reply = fixture.importDescriptor(metadataOnly);
        QVERIFY(expectError(reply, "InvalidInput",
                            "ImportCertificate from a metadata-only descriptor"));
        QVERIFY(expectAudit(fixture, audited, reply, importAction, QString(),
                            "ImportCertificate from a metadata-only descriptor"));
        audited = fixture.audit().size();

        QVERIFY(fixture.storedCertificateFiles().isEmpty());
        QCOMPARE(int(fixture.audit().size()), 5);

        // Nothing was stored, so a valid certificate still imports afterwards.
        reply = fixture.importCertificate(QStringLiteral("client.pem"), clientPem);
        QVERIFY(expectSuccess(reply, "s", "ImportCertificate after refused descriptors"));
        QVERIFY(expectAudit(fixture, audited, reply, importAction, QString::fromLatin1(clientId),
                            "ImportCertificate after refused descriptors"));
        QCOMPARE(fixture.catalogIdentifiers(), QList<QByteArray>{clientId});
    }

    void rejectsAnythingButOneOpenX509()
    {
        Fixture fixture(QStringLiteral("content"));
        QVERIFY(fixture.prepare());
        QVERIFY(fixture.serve());

        const QList<std::pair<QString, QByteArray>> rejected{
            {QStringLiteral("empty.pem"), QByteArray()},
            {QStringLiteral("chain.pem"), clientPem + caPem},
            {QStringLiteral("double-der.der"), clientDer + caDer},
            {QStringLiteral("trailing-text.pem"), clientPem + QByteArrayLiteral("trailing")},
            {QStringLiteral("trailing-byte.der"), clientDer + QByteArray(1, '\0')},
            {QStringLiteral("truncated.der"), clientDer.left(clientDer.size() - 1)},
            {QStringLiteral("key.pem"),
             QByteArrayLiteral("-----BEGIN PRIVATE KEY-----\nMIIBOgIBAAJBAK\n-----END PRIVATE KEY-----\n")},
            {QStringLiteral("pkcs12.bin"), QByteArray::fromHex("3082010a0201033082010006")},
            {QStringLiteral("garbage.bin"), QByteArrayLiteral("\x30\x82\x01\x00garbage")},
        };
        for (const auto &[name, contents] : rejected) {
            const auto audited = fixture.audit().size();
            const auto reply = fixture.importCertificate(name, contents);
            const auto what = QStringLiteral("ImportCertificate of ") + name;
            QVERIFY2(expectError(reply, "InvalidCertificate", qPrintable(what)), qPrintable(name));
            QVERIFY2(expectAudit(fixture, audited, reply, importAction, QString(), qPrintable(what)),
                     qPrintable(name));
        }

        const auto privateRoot = QString::fromLocal8Bit(qgetenv("SFERA_MACHINE_TEST_DIR"));
        QVERIFY(!privateRoot.isEmpty());
        const QList<std::pair<QString, const char *>> refusedMaterial{
            {QStringLiteral("machine-service.key"), "ImportCertificate of a refused private key"},
            {QStringLiteral("machine-service.p12"), "ImportCertificate of a refused container"},
        };
        for (const auto &[name, what] : refusedMaterial) {
            const auto path = privateRoot + QLatin1Char('/') + name;
            const int descriptor = openPath(path, O_RDONLY | O_NOFOLLOW);
            QVERIFY(descriptor >= 0);
            const auto closeDescriptor = qScopeGuard([&] { ::close(descriptor); });
            struct ::stat status;
            QVERIFY(::fstat(descriptor, &status) == 0);
            QVERIFY(S_ISREG(status.st_mode));
            QVERIFY(status.st_size > 0);
            const auto materialAudited = fixture.audit().size();
            const auto materialReply = fixture.importDescriptor(descriptor);
            QVERIFY(expectError(materialReply, "InvalidCertificate", what));
            QVERIFY(expectAudit(fixture, materialAudited, materialReply, importAction, QString(), what));
        }

        QVERIFY(fixture.storedCertificateFiles().isEmpty());
        QVERIFY(!QFileInfo::exists(fixture.metadataDirectory() + QStringLiteral("/catalog.sqlite3")));
        QCOMPARE(int(fixture.audit().size()), int(rejected.size() + 2));
        // CheckAuthorization still ran for each refused import, and it ran
        // before the payload was validated.
        QCOMPARE(int(fixture.authority().checks().size()), int(rejected.size() + 2));
        QVERIFY(checkAuthorityChecks(fixture));

        const auto audited = fixture.audit().size();
        const auto reply = fixture.importCertificate(QStringLiteral("client.pem"), clientPem);
        QVERIFY(expectSuccess(reply, "s", "ImportCertificate after refused payloads"));
        QVERIFY(expectAudit(fixture, audited, reply, importAction, QString::fromLatin1(clientId),
                            "ImportCertificate after refused payloads"));
        QCOMPARE(fixture.catalogIdentifiers(), QList<QByteArray>{clientId});
    }

    void refusesInvalidIdentifiersAndPageSizes()
    {
        Fixture fixture(QStringLiteral("arguments"));
        QVERIFY(fixture.prepare());
        QVERIFY(fixture.serve());
        qsizetype audited = fixture.audit().size();
        auto reply = fixture.importCertificate(QStringLiteral("ca.pem"), caPem);
        QVERIFY(expectSuccess(reply, "s", "ImportCertificate"));
        QVERIFY(expectAudit(fixture, audited, reply, importAction, QString::fromLatin1(caId),
                            "ImportCertificate"));
        audited = fixture.audit().size();

        const auto missing = QStringLiteral("sha256:") + QString(64, '0');
        QStringList malformed{
            QStringLiteral("sha256:"),
            QStringLiteral("sha256:") + QString(63, 'a'),
            QStringLiteral("sha256:") + QString(65, 'a'),
            QStringLiteral("sha256:") + QString(64, 'A'),
            QStringLiteral("SHA256:") + QString(64, 'a'),
            QStringLiteral("sha256:") + QString(63, 'a') + QLatin1Char('g'),
            QStringLiteral("sha256:") + QString(64, 'a') + QLatin1Char('\n'),
            QLatin1Char(' ') + QString::fromLatin1(caId),
            QStringLiteral("sha1:") + QString(64, 'a'),
        };
        // A refused argument is still one audited call, and the identifier the
        // caller sent is never echoed back as a confirmed one.
        for (const auto &id : malformed) {
            reply = fixture.getCertificate(id);
            QVERIFY2(expectError(reply, "InvalidInput",
                                 "GetCertificate with a malformed identifier"),
                     qPrintable(id));
            QVERIFY2(expectAudit(fixture, audited, reply, readAction, QString(),
                                 "GetCertificate with a malformed identifier"),
                     qPrintable(id));
            audited = fixture.audit().size();
            reply = fixture.deleteCertificate(id);
            QVERIFY2(expectError(reply, "InvalidInput",
                                 "DeleteCertificate with a malformed identifier"),
                     qPrintable(id));
            QVERIFY2(expectAudit(fixture, audited, reply, deleteAction, QString(),
                                 "DeleteCertificate with a malformed identifier"),
                     qPrintable(id));
            audited = fixture.audit().size();
            reply = fixture.listCertificates(id);
            QVERIFY2(expectError(reply, "InvalidInput",
                                 "ListCertificates with a malformed boundary"),
                     qPrintable(id));
            QVERIFY2(expectAudit(fixture, audited, reply, readAction, QString(),
                                 "ListCertificates with a malformed boundary"),
                     qPrintable(id));
            audited = fixture.audit().size();
        }

        reply = fixture.getCertificate(missing);
        QVERIFY(expectError(reply, "NotFound", "GetCertificate of a missing identifier"));
        QVERIFY(expectAudit(fixture, audited, reply, readAction, QString(),
                            "GetCertificate of a missing identifier"));
        audited = fixture.audit().size();
        reply = fixture.deleteCertificate(missing);
        QVERIFY(expectError(reply, "NotFound", "DeleteCertificate of a missing identifier"));
        QVERIFY(expectAudit(fixture, audited, reply, deleteAction, QString(),
                            "DeleteCertificate of a missing identifier"));
        audited = fixture.audit().size();

        // A valid boundary after every record is an empty page, not an error.
        reply = fixture.listCertificates(QStringLiteral("sha256:") + QString(64, 'f'));
        QVERIFY(expectSuccess(reply, "as", "ListCertificates from a boundary past the end"));
        QVERIFY(reply.arguments().value(0).toStringList().isEmpty());
        QVERIFY(expectAudit(fixture, audited, reply, readAction, QString(),
                            "ListCertificates from a boundary past the end"));
        audited = fixture.audit().size();

        for (const uint limit : {0u, 129u, 1000u, 0xffffffffu}) {
            reply = fixture.listCertificates(QString(), limit);
            QVERIFY2(expectError(reply, "InvalidInput",
                                 "ListCertificates with an out-of-range limit"),
                     qPrintable(QString::number(limit)));
            QVERIFY2(expectAudit(fixture, audited, reply, readAction, QString(),
                                 "ListCertificates with an out-of-range limit"),
                     qPrintable(QString::number(limit)));
            audited = fixture.audit().size();
        }
        for (const uint limit : {1u, 128u}) {
            reply = fixture.listCertificates(QString(), limit);
            QVERIFY(expectSuccess(reply, "as", "ListCertificates with an allowed limit"));
            QCOMPARE(reply.arguments().value(0).toStringList(),
                     QStringList{QString::fromLatin1(caId)});
            QVERIFY(expectAudit(fixture, audited, reply, readAction, QString(),
                                "ListCertificates with an allowed limit"));
            audited = fixture.audit().size();
        }

        QCOMPARE(fixture.catalogIdentifiers(), QList<QByteArray>{caId});
        // The import, three calls per malformed identifier, the two misses, the
        // boundary past the end and six limit calls.
        QCOMPARE(int(fixture.audit().size()), int(1 + 3 * malformed.size() + 9));
    }

    void deletesOneCertificateAndReportsTheMissingOne()
    {
        Fixture fixture(QStringLiteral("delete"));
        QVERIFY(fixture.prepare());
        QVERIFY(fixture.serve());
        qsizetype audited = fixture.audit().size();
        auto reply = fixture.importCertificate(QStringLiteral("ca.pem"), caPem);
        QVERIFY(expectSuccess(reply, "s", "ImportCertificate ca"));
        QVERIFY(expectAudit(fixture, audited, reply, importAction, QString::fromLatin1(caId),
                            "ImportCertificate ca"));
        audited = fixture.audit().size();
        reply = fixture.importCertificate(QStringLiteral("client.pem"), clientPem);
        QVERIFY(expectSuccess(reply, "s", "ImportCertificate client"));
        QVERIFY(expectAudit(fixture, audited, reply, importAction, QString::fromLatin1(clientId),
                            "ImportCertificate client"));
        audited = fixture.audit().size();

        reply = fixture.listCertificates();
        QVERIFY(expectSuccess(reply, "as", "ListCertificates before deletion"));
        QCOMPARE(reply.arguments().value(0).toStringList(), sortedIdentifiers({caId, clientId}));
        QVERIFY(expectAudit(fixture, audited, reply, readAction, QString(),
                            "ListCertificates before deletion"));
        audited = fixture.audit().size();

        reply = fixture.deleteCertificate(QString::fromLatin1(caId));
        QVERIFY(expectSuccess(reply, "", "DeleteCertificate"));
        QVERIFY(reply.arguments().isEmpty());
        QVERIFY(expectAudit(fixture, audited, reply, deleteAction, QString::fromLatin1(caId),
                            "DeleteCertificate"));
        audited = fixture.audit().size();
        reply = fixture.getCertificate(QString::fromLatin1(caId));
        QVERIFY(expectError(reply, "NotFound", "GetCertificate after deletion"));
        // The id the caller asked for was not confirmed, so it is not recorded.
        QVERIFY(expectAudit(fixture, audited, reply, readAction, QString(),
                            "GetCertificate after deletion"));
        audited = fixture.audit().size();
        reply = fixture.deleteCertificate(QString::fromLatin1(caId));
        QVERIFY(expectError(reply, "NotFound", "repeated DeleteCertificate"));
        QVERIFY(expectAudit(fixture, audited, reply, deleteAction, QString(),
                            "repeated DeleteCertificate"));
        audited = fixture.audit().size();

        reply = fixture.getCertificate(QString::fromLatin1(clientId));
        QVERIFY(expectSuccess(reply, "ay", "GetCertificate of the remaining certificate"));
        QCOMPARE(reply.arguments().value(0).toByteArray(), clientDer);
        QVERIFY(expectAudit(fixture, audited, reply, readAction, QString::fromLatin1(clientId),
                            "GetCertificate of the remaining certificate"));
        audited = fixture.audit().size();

        reply = fixture.listCertificates();
        QVERIFY(expectSuccess(reply, "as", "ListCertificates after deletion"));
        QCOMPARE(reply.arguments().value(0).toStringList(), QStringList{QString::fromLatin1(clientId)});
        QVERIFY(expectAudit(fixture, audited, reply, readAction, QString(),
                            "ListCertificates after deletion"));
        QCOMPARE(fixture.catalogIdentifiers(), QList<QByteArray>{clientId});
        QCOMPARE(int(fixture.storedCertificateFiles().size()), 1);
        QCOMPARE(int(fixture.audit().size()), 8);
    }

    void migrationRehearsalSyntheticCopies()
    {
        QTemporaryDir source(QStringLiteral("/tmp/sfera-migration-source-XXXXXX"));
        QVERIFY(source.isValid());
        const auto otherPem = readFixture(QStringLiteral("non-signing-ca.pem"));
        const auto otherDer = derFromPem(otherPem);
        QVERIFY(!otherDer.isEmpty());
        const auto otherId = catalogId(otherDer);
        const QMap<QByteArray, QByteArray> copies{
            {caId, caPem}, {otherId, otherPem}, {clientId, clientPem}};
        QCOMPARE(copies.size(), 3);
        const auto path = [&](const QByteArray &id) {
            return source.filePath(QStringLiteral("niti-%1.pem").arg(QString::fromLatin1(id.mid(7))));
        };
        for (auto it = copies.cbegin(); it != copies.cend(); ++it)
            QVERIFY(writeFile(path(it.key()), it.value()));

        enum class Route { MachinePublic, PersonalUndecided, PersonalReimport };
        struct Entry {
            QByteArray id;
            Route route;
        };
        QList<Entry> inventory{{caId, Route::MachinePublic}, {otherId, Route::MachinePublic},
                               {clientId, Route::PersonalUndecided}};
        Fixture fixture(QStringLiteral("migration"));
        QVERIFY(fixture.prepare());
        QVERIFY(fixture.serve());
        const QList<QByteArray> migrated{caDer, clientDer, otherDer};
        qsizetype audited = fixture.audit().size();
        auto reply = fixture.importCertificate(QStringLiteral("existing.pem"), otherPem);
        QVERIFY(expectSuccess(reply, "s", "Seed existing machine certificate"));
        QCOMPARE(reply.arguments().value(0).toString(), QString::fromLatin1(otherId));
        QVERIFY(expectAudit(fixture, audited, reply, importAction, QString::fromLatin1(otherId),
                            "Seed existing machine certificate", migrated));

        enum class Result { Blocked, RolledBack, Complete, Failed };
        const auto migrate = [&](bool denySecond) {
            QList<SferaCertificate::PublicCertificate> verified;
            for (const auto &entry : inventory) {
                if (entry.route == Route::PersonalUndecided)
                    return Result::Blocked;
                if (entry.route != Route::MachinePublic)
                    continue;
                QFile copy(path(entry.id));
                if (!copy.open(QIODevice::ReadOnly))
                    return Result::Blocked;
                const auto certificate = SferaCertificate::parsePublicCertificate(copy.readAll());
                if (copy.error() != QFile::NoError || !certificate || certificate->id != entry.id)
                    return Result::Blocked;
                verified.append(*certificate);
            }
            const auto beforeAudited = fixture.audit().size();
            const auto before = fixture.listCertificates();
            if (!expectSuccess(before, "as", "Read destination before migration")
                || !expectAudit(fixture, beforeAudited, before, readAction, QString(),
                                "Read destination before migration", migrated))
                return Result::Failed;
            const auto existing = before.arguments().value(0).toStringList();
            QStringList created;
            for (const auto &entry : verified) {
                if (denySecond && entry.id == otherId)
                    fixture.authority().setDecision(Authority::Decision::Deny);
                const auto importAudited = fixture.audit().size();
                const auto imported = fixture.importCertificate(QStringLiteral("verified.der"), entry.der);
                fixture.authority().setDecision(Authority::Decision::Allow);
                const auto id = QString::fromLatin1(entry.id);
                if (imported.type() == QDBusMessage::ErrorMessage) {
                    if (!expectError(imported, "Denied", "Migration denied")
                        || !expectAudit(fixture, importAudited, imported, importAction, QString(),
                                        "Migration denied", migrated))
                        return Result::Failed;
                    for (const auto &createdId : created) {
                        const auto undoAudited = fixture.audit().size();
                        const auto undone = fixture.deleteCertificate(createdId);
                        if (!expectSuccess(undone, "", "Undo new import")
                            || !expectAudit(fixture, undoAudited, undone, deleteAction, createdId,
                                            "Undo new import", migrated))
                            return Result::Failed;
                    }
                    return Result::RolledBack;
                }
                // A replay of an identifier that already exists is still one
                // successful call, and it confirms that same identifier again.
                if (!expectSuccess(imported, "s", "Migrate public certificate")
                    || imported.arguments().value(0).toString() != id
                    || !expectAudit(fixture, importAudited, imported, importAction, id,
                                    "Migrate public certificate", migrated))
                    return Result::Failed;
                if (!existing.contains(id))
                    created.append(id);
            }
            return Result::Complete;
        };

        const auto checks = fixture.authority().checks().size();
        QVERIFY(migrate(false) == Result::Blocked);
        QCOMPARE(fixture.authority().checks().size(), checks);
        QCOMPARE(int(fixture.audit().size()), 1);
        inventory.last().route = Route::PersonalReimport;
        for (const auto &badCopy : {clientPem, QByteArray()}) {
            QVERIFY(writeFile(path(otherId), badCopy));
            const auto result = migrate(false);
            QCOMPARE(fixture.catalogIdentifiers(), QList<QByteArray>{otherId});
            QVERIFY(result == Result::Blocked);
            QCOMPARE(fixture.authority().checks().size(), checks);
            QCOMPARE(int(fixture.audit().size()), 1);
        }
        QVERIFY(writeFile(path(otherId), otherPem));
        QVERIFY(migrate(true) == Result::RolledBack);
        QVERIFY(hasAuthorityCheck(fixture, deleteAction, 0));
        audited = fixture.audit().size();
        reply = fixture.listCertificates();
        QVERIFY(expectSuccess(reply, "as", "List after rollback"));
        QCOMPARE(reply.arguments().value(0).toStringList(), sortedIdentifiers({otherId}));
        QVERIFY(expectAudit(fixture, audited, reply, readAction, QString(), "List after rollback",
                            migrated));
        audited = fixture.audit().size();
        reply = fixture.getCertificate(QString::fromLatin1(otherId));
        QVERIFY(expectSuccess(reply, "ay", "Read original after rollback"));
        QVERIFY(reply.arguments().value(0).toByteArray() == otherDer);
        QVERIFY(expectAudit(fixture, audited, reply, readAction, QString::fromLatin1(otherId),
                            "Read original after rollback", migrated));

        for (const bool denySecond : {false, true, false}) {
            const auto beforePass = fixture.audit().size();
            QVERIFY(migrate(denySecond) == (denySecond ? Result::RolledBack : Result::Complete));
            QCOMPARE(fixture.audit().size(), beforePass + 3);
            audited = fixture.audit().size();
            reply = fixture.listCertificates();
            QVERIFY(expectSuccess(reply, "as", "List migrated certificates"));
            QCOMPARE(reply.arguments().value(0).toStringList(), sortedIdentifiers({caId, otherId}));
            QVERIFY(expectAudit(fixture, audited, reply, readAction, QString(),
                                "List migrated certificates", migrated));
            for (const auto &id : {caId, otherId}) {
                audited = fixture.audit().size();
                reply = fixture.getCertificate(QString::fromLatin1(id));
                QVERIFY(expectSuccess(reply, "ay", "Read migrated certificate"));
                QVERIFY(reply.arguments().value(0).toByteArray() == derFromPem(copies.value(id)));
                QVERIFY(expectAudit(fixture, audited, reply, readAction, QString::fromLatin1(id),
                                    "Read migrated certificate", migrated));
            }
        }
        for (auto it = copies.cbegin(); it != copies.cend(); ++it) {
            QFile copy(path(it.key()));
            QVERIFY(copy.open(QIODevice::ReadOnly));
            QVERIFY(copy.readAll() == it.value());
        }
        // The seed, the denied rollback pass with its two follow-up reads, and
        // three passes of three migration calls and three reads each.
        QCOMPARE(int(fixture.audit().size()), 1 + 4 + 2 + 3 * 6);
        QVERIFY(checkAuthorityChecks(fixture));
    }
};

static int jointTest(const QString &client)
{
    for (bool rsa : {false, true}) {
        FixtureProvider provider;
        Fixture fixture(QStringLiteral("joint"));
        if (!fixture.prepare())
            return 1;
        SferaMachineKeys::Pkcs11Provider token(fixture.metadataDirectory(), TestToken::module());
        SferaMachineKeys::Provider *keys = &provider;
        if (rsa)
            keys = &token;
        if (!fixture.serve(::getuid(), keys))
            return 1;
        MachineCatalog catalog(fixture.metadataDirectory(), fixture.certificatesDirectory());
        QByteArray id;
        const auto der = rsa ? TestToken::certificate() : provider.generate(false);
        if (catalog.importCertificate(der, id) != MachineCatalog::Error::None
            || (rsa && !provision(fixture.metadataDirectory(), id)))
            return 1;
        QProcess process;
        process.setProcessChannelMode(QProcess::ForwardedChannels);
        QEventLoop loop;
        QObject::connect(&process, &QProcess::finished, &loop, &QEventLoop::quit);
        QObject::connect(&process, &QProcess::errorOccurred, &loop, &QEventLoop::quit);
        QTimer::singleShot(3 * callTimeoutMs, &loop, &QEventLoop::quit);
        process.start(client, {QString::fromLatin1(id), rsa ? "rsa" : "ec"});
        loop.exec();
        if (process.state() != QProcess::NotRunning || process.exitStatus() != QProcess::NormalExit
            || process.exitCode() != 0)
            return 1;
        const auto audit = fixture.audit();
        if (audit.size() != 7 || audit.first().value("action").toString() != QLatin1String(readAction)
            || audit.first().value("result").toString() != "NotFound")
            return 1;
        for (const auto index : {3, 6}) {
            if (audit[index].value("action").toString() != QLatin1String(signAction)
                || audit[index].value("result").toString() != "Success")
                return 1;
        }
    }
    return 0;
}

int main(int argc, char **argv)
{
    if (!validMachinePanelEnvironment())
        return 1;
    QApplication app(argc, argv);
    if (argc == 3 && QByteArrayView(argv[1]) == "--joint")
        return jointTest(QString::fromLocal8Bit(argv[2]));
    MachineServiceTest test;
    return QTest::qExec(&test, argc, argv);
}

#include "machine_service_test.moc"
