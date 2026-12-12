#include "machine_catalog.h"
#include "machine_service.h"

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
#include <QRegularExpression>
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

// Only an explicitly supplied per-run directory and the system-bus address of
// the socket inside it are accepted; there is no ambient bus fallback.
QString privateAddress()
{
    const auto dir = qEnvironmentVariable("SFERA_MACHINE_TEST_DIR");
    const auto address = qEnvironmentVariable("DBUS_SYSTEM_BUS_ADDRESS");
    if (!QRegularExpression("\\A/tmp/[A-Za-z0-9._/-]+\\z").match(dir).hasMatch()
        || QDir::cleanPath(dir) != dir || QFileInfo(dir).canonicalFilePath() != dir)
        return {};
    const auto socket = dir + "/bus";
    const auto prefix = "unix:path=" + socket;
    const auto suffix = address.mid(prefix.size());
    struct stat status {};
    if (::lstat(QFile::encodeName(socket).constData(), &status) != 0 || !S_ISSOCK(status.st_mode)
        || !address.startsWith(prefix)
        || (!suffix.isEmpty()
            && !QRegularExpression("\\A,guid=[0-9a-fA-F]{32}\\z").match(suffix).hasMatch()))
        return {};
    return address;
}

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

// One private bus, three connections: the authority double owns the polkit name
// on its own connection, the service talks to it over the second, and the test
// calls from its own so the service sees a different verified unique sender.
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
        if (m_objectRegistered)
            m_server.unregisterObject(QString::fromLatin1(servicePath));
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

    bool serve()
    {
        if (!m_server.registerObject(QString::fromLatin1(servicePath),
                                     QString::fromLatin1(serviceInterface), &service(),
                                     QDBusConnection::ExportAllSlots))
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
    MachineCertificateService &service()
    {
        if (!m_service) {
            m_service = std::make_unique<MachineCertificateService>(
                m_server, MachineCatalog(metadataDirectory(), certificatesDirectory()),
                [this](const QJsonObject &record) { m_audit.append(record); });
        }
        return *m_service;
    }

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
            if (check.subjectDetails.value(QStringLiteral("name")).toString()
                != fixture.clientName()) {
                qWarning("subject is not the verified unique sender %s",
                         qPrintable(fixture.clientName()));
                return false;
            }
            if (check.action != QLatin1String(readAction)
                && check.action != QLatin1String(importAction)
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

    // The audit boundary carries only the documented fields, and neither a path
    // nor certificate bytes ever reach it.
    bool checkAuditHygiene(const Fixture &fixture) const
    {
        const auto forbidden = fixture.forbiddenAuditFragments({caDer, clientDer});
        const QStringList allowedKeys{
            QStringLiteral("action"), QStringLiteral("uid"), QStringLiteral("sender"),
            QStringLiteral("result"), QStringLiteral("credential_id"), QStringLiteral("session_id"),
        };
        for (const auto &record : fixture.audit()) {
            for (const auto &required : allowedKeys.mid(0, 4)) {
                if (!record.contains(required)) {
                    qWarning("an audit record is missing the %s field", qPrintable(required));
                    return false;
                }
            }
            for (const auto &key : record.keys()) {
                if (!allowedKeys.contains(key)) {
                    qWarning("unexpected audit field %s", qPrintable(key));
                    return false;
                }
            }
            const auto uid = record.value(QStringLiteral("uid"));
            if (!uid.isNull() && uid.toInteger(-1) != static_cast<qint64>(::geteuid())) {
                qWarning("audit uid is neither null nor the verified uid");
                return false;
            }
            if (record.value(QStringLiteral("sender")).toString() != fixture.clientName()) {
                qWarning("audit sender is not the verified unique caller name");
                return false;
            }
            const auto text = QString::fromUtf8(QJsonDocument(record).toJson(QJsonDocument::Compact));
            for (const auto &fragment : forbidden) {
                if (!fragment.isEmpty() && text.contains(fragment, Qt::CaseInsensitive)) {
                    qWarning("an audit record carries a path or certificate payload");
                    return false;
                }
            }
        }
        return true;
    }

    QString auditResult(const QJsonObject &record) const
    {
        return record.value(QStringLiteral("result")).toString();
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

        auto reply = fixture.listCertificates();
        QVERIFY(expectSuccess(reply, "as", "ListCertificates on an empty catalog"));
        QVERIFY(reply.arguments().value(0).toStringList().isEmpty());

        reply = fixture.importCertificate(QStringLiteral("certificate.pem"), clientPem);
        QVERIFY(expectSuccess(reply, "s", "ImportCertificate"));
        QCOMPARE(reply.arguments().value(0).toString(), QString::fromLatin1(clientId));

        reply = fixture.getCertificate(QString::fromLatin1(clientId));
        QVERIFY(expectSuccess(reply, "ay", "GetCertificate"));
        QCOMPARE(reply.arguments().value(0).toByteArray(), clientDer);

        reply = fixture.deleteCertificate(QString::fromLatin1(clientId));
        QVERIFY(expectSuccess(reply, "", "DeleteCertificate"));
        QVERIFY(reply.arguments().isEmpty());

        // The personal interface and a neighbouring path belong to no slice of
        // this service: they are D-Bus errors, never empty successful replies.
        const auto personal = fixture.callNothing(QString::fromLatin1(servicePath),
                                                  QString::fromLatin1(personalInterface),
                                                  QStringLiteral("List"));
        QCOMPARE(personal.type(), QDBusMessage::ErrorMessage);
        QVERIFY(!personal.errorName().startsWith(QLatin1String(errorPrefix)));
        const auto otherPath = fixture.callAt(QStringLiteral("/ru/medusa/sfera/Absent"),
                                              QString::fromLatin1(serviceInterface),
                                              QStringLiteral("ListCertificates"),
                                              QVariantList{QString(), QVariant(128u)});
        QCOMPARE(otherPath.type(), QDBusMessage::ErrorMessage);
        QVERIFY(!otherPath.errorName().startsWith(QLatin1String(errorPrefix)));

        QVERIFY(!fixture.audit().isEmpty());
        QVERIFY(checkAuthorityChecks(fixture));
        QVERIFY(checkAuditHygiene(fixture));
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

        QVERIFY(expectError(fixture.listCertificates(), "Denied", "denied ListCertificates"));
        QVERIFY(expectError(fixture.getCertificate(QString::fromLatin1(clientId)), "Denied",
                            "denied GetCertificate"));
        QVERIFY(expectError(fixture.deleteCertificate(QString::fromLatin1(clientId)), "Denied",
                            "denied DeleteCertificate"));
        QVERIFY(expectError(fixture.importDescriptor(descriptor), "Denied",
                            "denied ImportCertificate"));

        QVERIFY(!QFileInfo::exists(fixture.metadataDirectory()));
        QVERIFY(!QFileInfo::exists(fixture.certificatesDirectory()));
        QCOMPARE(int(fixture.audit().size()), 4);
        for (const auto &record : fixture.audit()) {
            QCOMPARE(auditResult(record), QStringLiteral("Denied"));
            QVERIFY(!record.contains(QStringLiteral("credential_id")));
        }
        QVERIFY(checkAuditHygiene(fixture));

        // Authorization comes first: with it granted, the same call reaches the
        // unprovisioned catalog and reports it as unavailable.
        fixture.authority().setDecision(Authority::Decision::Allow);
        QVERIFY(expectError(fixture.listCertificates(), "StorageUnavailable",
                            "ListCertificates without a catalog"));
        QVERIFY(!QFileInfo::exists(fixture.metadataDirectory()));
        QVERIFY(!QFileInfo::exists(fixture.certificatesDirectory()));
    }

    void mapsEachMethodToItsActionAndInteractivity()
    {
        Fixture fixture(QStringLiteral("actions"));
        QVERIFY(fixture.prepare());
        QVERIFY(fixture.serve());

        QVERIFY(expectSuccess(fixture.listCertificates(), "as", "ListCertificates"));
        QVERIFY(expectSuccess(fixture.listCertificates(QString(), 128, true), "as",
                              "interactive ListCertificates"));
        QVERIFY(expectSuccess(fixture.importCertificate(QStringLiteral("client.pem"), clientPem),
                              "s", "ImportCertificate"));
        QVERIFY(expectSuccess(fixture.getCertificate(QString::fromLatin1(clientId)), "ay",
                              "GetCertificate"));
        QVERIFY(expectSuccess(fixture.deleteCertificate(QString::fromLatin1(clientId)), "",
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
        QCOMPARE(auditResult(fixture.audit().at(0)), QStringLiteral("Success"));
        QCOMPARE(fixture.audit().at(0).value(QStringLiteral("action")).toString(),
                 QString::fromLatin1(readAction));
        QCOMPARE(fixture.audit().at(2).value(QStringLiteral("action")).toString(),
                 QString::fromLatin1(importAction));
        QCOMPARE(fixture.audit().at(4).value(QStringLiteral("action")).toString(),
                 QString::fromLatin1(deleteAction));
        QVERIFY(checkAuditHygiene(fixture));
    }

    void refusesRefusingMalformedAndAbsentAuthority()
    {
        Fixture fixture(QStringLiteral("authority-states"));
        QVERIFY(fixture.prepare());
        QVERIFY(fixture.serve());

        fixture.authority().setDecision(Authority::Decision::Deny);
        QVERIFY(expectError(fixture.importCertificate(QStringLiteral("denied.pem"), clientPem),
                            "Denied", "ImportCertificate with a refusing authority"));

        fixture.authority().setDecision(Authority::Decision::Failure);
        QVERIFY(expectError(fixture.listCertificates(), "Denied",
                            "ListCertificates with a failing authority"));

        fixture.authority().setDecision(Authority::Decision::Malformed);
        QVERIFY(expectError(fixture.getCertificate(QString::fromLatin1(clientId)), "Denied",
                            "GetCertificate with a malformed authority reply"));

        fixture.authority().setDecision(Authority::Decision::Allow);
        fixture.dropAuthority();
        QVERIFY(expectError(fixture.deleteCertificate(QString::fromLatin1(clientId)), "Denied",
                            "DeleteCertificate without an authority"));

        QVERIFY(fixture.storedCertificateFiles().isEmpty());
        QVERIFY(!QFileInfo::exists(fixture.metadataDirectory() + QStringLiteral("/catalog.sqlite3")));
        QCOMPARE(int(fixture.audit().size()), 4);
        for (const auto &record : fixture.audit()) {
            QCOMPARE(auditResult(record), QStringLiteral("Denied"));
            QVERIFY(!record.contains(QStringLiteral("credential_id")));
        }
        QVERIFY(checkAuditHygiene(fixture));
    }

    void authorizedImportReadsBackAndKeepsOneIdentifier()
    {
        Fixture fixture(QStringLiteral("import"));
        QVERIFY(fixture.prepare());
        QVERIFY(fixture.serve());

        auto reply = fixture.importCertificate(QStringLiteral("client.pem"), clientPem);
        QVERIFY(expectSuccess(reply, "s", "ImportCertificate from PEM"));
        QCOMPARE(reply.arguments().value(0).toString(), QString::fromLatin1(clientId));

        // The same certificate as DER is the same record, not a second one.
        reply = fixture.importCertificate(QStringLiteral("client.der"), clientDer);
        QVERIFY(expectSuccess(reply, "s", "ImportCertificate from DER"));
        QCOMPARE(reply.arguments().value(0).toString(), QString::fromLatin1(clientId));

        // Whitespace around the PEM block is allowed.
        reply = fixture.importCertificate(QStringLiteral("padded.pem"),
                                          QByteArrayLiteral("\n ") + clientPem + QByteArrayLiteral(" \n"));
        QVERIFY(expectSuccess(reply, "s", "ImportCertificate with surrounding whitespace"));
        QCOMPARE(reply.arguments().value(0).toString(), QString::fromLatin1(clientId));

        reply = fixture.getCertificate(QString::fromLatin1(clientId));
        QVERIFY(expectSuccess(reply, "ay", "GetCertificate"));
        QCOMPARE(reply.arguments().value(0).toByteArray(), clientDer);

        reply = fixture.listCertificates();
        QVERIFY(expectSuccess(reply, "as", "ListCertificates"));
        QCOMPARE(reply.arguments().value(0).toStringList(),
                 QStringList{QString::fromLatin1(clientId)});

        reply = fixture.listCertificates(QString::fromLatin1(clientId));
        QVERIFY(expectSuccess(reply, "as", "ListCertificates after the last identifier"));
        QVERIFY(reply.arguments().value(0).toStringList().isEmpty());

        QCOMPARE(fixture.catalogIdentifiers(), QList<QByteArray>{clientId});
        // One canonical file is stored; neither input name is kept.
        QCOMPARE(int(fixture.storedCertificateFiles().size()), 1);
        QVERIFY(!fixture.storedCertificateFiles().contains(QStringLiteral("client.pem")));
        QVERIFY(!fixture.storedCertificateFiles().contains(QStringLiteral("client.der")));
        QVERIFY(!fixture.storedCertificateFiles().contains(QStringLiteral("padded.pem")));

        QCOMPARE(int(fixture.audit().size()), 6);
        for (const auto &record : fixture.audit())
            QCOMPARE(auditResult(record), QStringLiteral("Success"));
        QCOMPARE(fixture.audit().at(0).value(QStringLiteral("credential_id")).toString(),
                 QString::fromLatin1(clientId));
        QVERIFY(!fixture.audit().at(5).contains(QStringLiteral("credential_id")));
        QVERIFY(checkAuthorityChecks(fixture));
        QVERIFY(checkAuditHygiene(fixture));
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

        const auto reply = fixture.importDescriptor(descriptor);
        QVERIFY(expectSuccess(reply, "s", "ImportCertificate from a shifted descriptor"));
        QCOMPARE(reply.arguments().value(0).toString(), QString::fromLatin1(clientId));
        // The service read from offset zero, which is why the caller's shared
        // file description still points where it did.
        QVERIFY(::lseek(descriptor, 0, SEEK_CUR) == 3);

        const auto fetched = fixture.getCertificate(QString::fromLatin1(clientId));
        QVERIFY(expectSuccess(fetched, "ay", "GetCertificate"));
        QCOMPARE(fetched.arguments().value(0).toByteArray(), clientDer);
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
        QVERIFY(expectError(fixture.importDescriptor(directory), "InvalidInput",
                            "ImportCertificate from a directory"));

        const auto fifoPath = fixture.path() + QStringLiteral("/fifo");
        QCOMPARE(::mkfifo(QFile::encodeName(fifoPath).constData(), 0600), 0);
        const int fifo = openPath(fifoPath, O_RDONLY | O_NONBLOCK);
        QVERIFY(fifo >= 0);
        const auto closeFifo = qScopeGuard([&] { ::close(fifo); });
        QVERIFY(expectError(fixture.importDescriptor(fifo), "InvalidInput",
                            "ImportCertificate from a FIFO"));

        const auto writeOnlyPath = fixture.path() + QStringLiteral("/write-only.pem");
        QVERIFY(writeFile(writeOnlyPath, clientPem));
        const int writeOnly = openPath(writeOnlyPath, O_WRONLY);
        QVERIFY(writeOnly >= 0);
        const auto closeWriteOnly = qScopeGuard([&] { ::close(writeOnly); });
        QVERIFY(expectError(fixture.importDescriptor(writeOnly), "InvalidInput",
                            "ImportCertificate from a write-only descriptor"));

        const auto oversizedPath = fixture.path() + QStringLiteral("/oversized.bin");
        const int oversized = openPath(oversizedPath, O_RDWR | O_CREAT);
        QVERIFY(oversized >= 0);
        const auto closeOversized = qScopeGuard([&] { ::close(oversized); });
        QCOMPARE(::ftruncate(oversized, maxImportSize + 1), 0);
        QVERIFY(expectError(fixture.importDescriptor(oversized), "InvalidInput",
                            "ImportCertificate over the 16 MiB limit"));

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
        QVERIFY(expectError(fixture.importDescriptor(metadataOnly), "InvalidInput",
                            "ImportCertificate from a metadata-only descriptor"));

        QVERIFY(fixture.storedCertificateFiles().isEmpty());
        QCOMPARE(int(fixture.audit().size()), 5);
        for (const auto &record : fixture.audit()) {
            QCOMPARE(auditResult(record), QStringLiteral("InvalidInput"));
            QVERIFY(!record.contains(QStringLiteral("credential_id")));
        }
        QVERIFY(checkAuditHygiene(fixture));

        // Nothing was stored, so a valid certificate still imports afterwards.
        QVERIFY(expectSuccess(fixture.importCertificate(QStringLiteral("client.pem"), clientPem),
                              "s", "ImportCertificate after refused descriptors"));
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
            const auto reply = fixture.importCertificate(name, contents);
            QVERIFY2(expectError(reply, "InvalidCertificate",
                                 qPrintable(QStringLiteral("ImportCertificate of ") + name)),
                     qPrintable(name));
        }

        QVERIFY(fixture.storedCertificateFiles().isEmpty());
        QVERIFY(!QFileInfo::exists(fixture.metadataDirectory() + QStringLiteral("/catalog.sqlite3")));
        QCOMPARE(int(fixture.audit().size()), int(rejected.size()));
        for (const auto &record : fixture.audit()) {
            QCOMPARE(auditResult(record), QStringLiteral("InvalidCertificate"));
            QVERIFY(!record.contains(QStringLiteral("credential_id")));
        }
        QVERIFY(checkAuditHygiene(fixture));
        // CheckAuthorization still ran for each refused import, and it ran
        // before the payload was validated.
        QCOMPARE(int(fixture.authority().checks().size()), int(rejected.size()));
        QVERIFY(checkAuthorityChecks(fixture));

        const auto reply = fixture.importCertificate(QStringLiteral("client.pem"), clientPem);
        QVERIFY(expectSuccess(reply, "s", "ImportCertificate after refused payloads"));
        QCOMPARE(fixture.catalogIdentifiers(), QList<QByteArray>{clientId});
    }

    void refusesInvalidIdentifiersAndPageSizes()
    {
        Fixture fixture(QStringLiteral("arguments"));
        QVERIFY(fixture.prepare());
        QVERIFY(fixture.serve());
        QVERIFY(expectSuccess(fixture.importCertificate(QStringLiteral("ca.pem"), caPem), "s",
                              "ImportCertificate"));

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
        for (const auto &id : malformed) {
            QVERIFY2(expectError(fixture.getCertificate(id), "InvalidInput",
                                 "GetCertificate with a malformed identifier"),
                     qPrintable(id));
            QVERIFY2(expectError(fixture.deleteCertificate(id), "InvalidInput",
                                 "DeleteCertificate with a malformed identifier"),
                     qPrintable(id));
            QVERIFY2(expectError(fixture.listCertificates(id), "InvalidInput",
                                 "ListCertificates with a malformed boundary"),
                     qPrintable(id));
        }

        QVERIFY(expectError(fixture.getCertificate(missing), "NotFound",
                            "GetCertificate of a missing identifier"));
        QVERIFY(expectError(fixture.deleteCertificate(missing), "NotFound",
                            "DeleteCertificate of a missing identifier"));

        // A valid boundary after every record is an empty page, not an error.
        auto reply = fixture.listCertificates(QStringLiteral("sha256:") + QString(64, 'f'));
        QVERIFY(expectSuccess(reply, "as", "ListCertificates from a boundary past the end"));
        QVERIFY(reply.arguments().value(0).toStringList().isEmpty());

        for (const uint limit : {0u, 129u, 1000u, 0xffffffffu}) {
            QVERIFY2(expectError(fixture.listCertificates(QString(), limit), "InvalidInput",
                                 "ListCertificates with an out-of-range limit"),
                     qPrintable(QString::number(limit)));
        }
        for (const uint limit : {1u, 128u}) {
            reply = fixture.listCertificates(QString(), limit);
            QVERIFY(expectSuccess(reply, "as", "ListCertificates with an allowed limit"));
            QCOMPARE(reply.arguments().value(0).toStringList(),
                     QStringList{QString::fromLatin1(caId)});
        }

        QCOMPARE(fixture.catalogIdentifiers(), QList<QByteArray>{caId});
        // Only the import confirms a credential id to the audit trail; reads,
        // listings and refusals carry no identifier.
        for (const auto &record : fixture.audit()) {
            const auto result = auditResult(record);
            QVERIFY2(result == QStringLiteral("Success") || result == QStringLiteral("InvalidInput")
                         || result == QStringLiteral("NotFound"),
                     qPrintable(result));
            const auto action = record.value(QStringLiteral("action")).toString();
            if (result == QStringLiteral("Success")
                && action == QLatin1String(importAction)) {
                QCOMPARE(record.value(QStringLiteral("credential_id")).toString(),
                         QString::fromLatin1(caId));
            } else {
                QVERIFY(!record.contains(QStringLiteral("credential_id")));
            }
        }
        QVERIFY(checkAuditHygiene(fixture));
    }

    void deletesOneCertificateAndReportsTheMissingOne()
    {
        Fixture fixture(QStringLiteral("delete"));
        QVERIFY(fixture.prepare());
        QVERIFY(fixture.serve());
        QVERIFY(expectSuccess(fixture.importCertificate(QStringLiteral("ca.pem"), caPem), "s",
                              "ImportCertificate ca"));
        QVERIFY(expectSuccess(fixture.importCertificate(QStringLiteral("client.pem"), clientPem),
                              "s", "ImportCertificate client"));

        auto reply = fixture.listCertificates();
        QVERIFY(expectSuccess(reply, "as", "ListCertificates before deletion"));
        QCOMPARE(reply.arguments().value(0).toStringList(), sortedIdentifiers({caId, clientId}));

        reply = fixture.deleteCertificate(QString::fromLatin1(caId));
        QVERIFY(expectSuccess(reply, "", "DeleteCertificate"));
        QVERIFY(reply.arguments().isEmpty());
        QVERIFY(expectError(fixture.getCertificate(QString::fromLatin1(caId)), "NotFound",
                            "GetCertificate after deletion"));
        QVERIFY(expectError(fixture.deleteCertificate(QString::fromLatin1(caId)), "NotFound",
                            "repeated DeleteCertificate"));

        reply = fixture.getCertificate(QString::fromLatin1(clientId));
        QVERIFY(expectSuccess(reply, "ay", "GetCertificate of the remaining certificate"));
        QCOMPARE(reply.arguments().value(0).toByteArray(), clientDer);

        reply = fixture.listCertificates();
        QVERIFY(expectSuccess(reply, "as", "ListCertificates after deletion"));
        QCOMPARE(reply.arguments().value(0).toStringList(), QStringList{QString::fromLatin1(clientId)});
        QCOMPARE(fixture.catalogIdentifiers(), QList<QByteArray>{clientId});
        QCOMPARE(int(fixture.storedCertificateFiles().size()), 1);
        QVERIFY(checkAuditHygiene(fixture));
    }
};

QTEST_GUILESS_MAIN(MachineServiceTest)
#include "machine_service_test.moc"
