#include "machine_catalog.h"

#include <QCryptographicHash>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QList>
#include <QRegularExpression>
#include <QScopeGuard>
#include <QStringList>
#include <QTemporaryDir>
#include <QTest>
#include <sqlite3.h>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <openssl/bio.h>
#include <openssl/pem.h>
#include <openssl/pkcs12.h>
#include <openssl/x509.h>

#include <algorithm>
#include <cerrno>
#include <initializer_list>

#ifndef SFERA_TEST_FIXTURES
#error "SFERA_TEST_FIXTURES must name the Sfera certificate fixture directory"
#endif

namespace {
using Error = MachineCatalog::Error;

const char *errorName(Error error)
{
    switch (error) {
    case Error::None:
        return "None";
    case Error::InvalidInput:
        return "InvalidInput";
    case Error::InvalidCertificate:
        return "InvalidCertificate";
    case Error::NotFound:
        return "NotFound";
    case Error::StorageUnavailable:
        return "StorageUnavailable";
    case Error::Failed:
        return "Failed";
    }
    return "unknown";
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

QByteArray pkcs12CertificateOnly(const QByteArray &pem)
{
    QByteArray container;
    BIO *bio = BIO_new_mem_buf(pem.constData(), pem.size());
    if (!bio)
        return container;
    const auto freeBio = qScopeGuard([&] { BIO_free_all(bio); });
    X509 *certificate = PEM_read_bio_X509(bio, nullptr, nullptr, nullptr);
    if (!certificate)
        return container;
    const auto freeCertificate = qScopeGuard([&] { X509_free(certificate); });
    PKCS12 *pkcs12 = PKCS12_create("", nullptr, nullptr, certificate, nullptr, -1, -1, 0, PKCS12_DEFAULT_ITER, 0);
    if (!pkcs12)
        return container;
    const auto freePkcs12 = qScopeGuard([&] { PKCS12_free(pkcs12); });
    int length = i2d_PKCS12(pkcs12, nullptr);
    if (length <= 0)
        return container;
    container.resize(length);
    auto output = reinterpret_cast<unsigned char *>(container.data());
    if (i2d_PKCS12(pkcs12, &output) != length)
        container.clear();
    return container;
}

bool isPrivateDirectory(const QString &path)
{
    const auto owner = QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ExeOwner;
    const auto shared = QFileDevice::ReadGroup | QFileDevice::WriteGroup | QFileDevice::ExeGroup
        | QFileDevice::ReadOther | QFileDevice::WriteOther | QFileDevice::ExeOther;
    const auto permissions = QFileInfo(path).permissions();
    return (permissions & owner) == owner && !(permissions & shared);
}

bool createPrivateDirectory(const QString &path)
{
    return QDir().mkdir(path)
        && QFile::setPermissions(path, QFileDevice::ReadOwner | QFileDevice::WriteOwner
                                           | QFileDevice::ExeOwner)
        && isPrivateDirectory(path);
}

bool createSymlink(const QString &target, const QString &linkPath)
{
    const auto encodedTarget = QFile::encodeName(target);
    const auto encodedLink = QFile::encodeName(linkPath);
    return ::symlink(encodedTarget.constData(), encodedLink.constData()) == 0;
}

bool execSql(const QString &databasePath, const QByteArray &sql,
             int flags = SQLITE_OPEN_READWRITE)
{
    sqlite3 *database = nullptr;
    if (sqlite3_open_v2(databasePath.toUtf8().constData(), &database, flags, nullptr) != SQLITE_OK
        || !database) {
        if (database)
            sqlite3_close(database);
        return false;
    }
    const auto close = qScopeGuard([&] { sqlite3_close(database); });
    return sqlite3_exec(database, sql.constData(), nullptr, nullptr, nullptr) == SQLITE_OK;
}

bool queryValue(const QString &databasePath, const QByteArray &sql, QByteArray &value)
{
    value.clear();
    sqlite3 *database = nullptr;
    if (sqlite3_open_v2(databasePath.toUtf8().constData(), &database, SQLITE_OPEN_READWRITE, nullptr)
            != SQLITE_OK
        || !database) {
        if (database)
            sqlite3_close(database);
        return false;
    }
    const auto close = qScopeGuard([&] { sqlite3_close(database); });
    sqlite3_stmt *query = nullptr;
    if (sqlite3_prepare_v2(database, sql.constData(), -1, &query, nullptr) != SQLITE_OK)
        return false;
    const auto finalize = qScopeGuard([&] { sqlite3_finalize(query); });
    if (sqlite3_step(query) != SQLITE_ROW)
        return false;
    value = QByteArray(reinterpret_cast<const char *>(sqlite3_column_text(query, 0)),
                       sqlite3_column_bytes(query, 0));
    return true;
}

bool setUserVersion(const QString &databasePath, int version)
{
    return execSql(databasePath, QStringLiteral("PRAGMA user_version = %1").arg(version).toUtf8());
}

bool createEmptyWalDatabase(const QString &databasePath)
{
    QByteArray mode;
    return execSql(databasePath, "PRAGMA journal_mode = WAL",
                   SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE)
        && queryValue(databasePath, "PRAGMA journal_mode", mode) && mode == "wal";
}

int userVersion(const QString &databasePath)
{
    QByteArray value;
    return queryValue(databasePath, "PRAGMA user_version", value) ? value.toInt() : -1;
}

int schemaObjectCount(const QString &databasePath)
{
    QByteArray value;
    return queryValue(databasePath, "SELECT count(*) FROM sqlite_master", value) ? value.toInt() : -1;
}

bool isPrivateRegularFile(const QString &path)
{
    struct stat info {};
    if (::lstat(QFile::encodeName(path).constData(), &info) != 0)
        return false;
    return S_ISREG(info.st_mode) && info.st_uid == ::geteuid() && info.st_nlink == 1
        && (info.st_mode & 07777) == 0600;
}

QStringList entryNames(const QString &directory)
{
    return QDir(directory).entryList(QDir::AllEntries | QDir::Hidden | QDir::System | QDir::NoDotAndDotDot,
                                     QDir::Name);
}

QByteArray fileDigest(const QString &path)
{
    QFile file(path);
    QCryptographicHash hash(QCryptographicHash::Sha256);
    if (!isPrivateRegularFile(path) || !file.open(QIODevice::ReadOnly) || !hash.addData(&file))
        return {};
    return hash.result();
}

QByteArray bindingContent(const QByteArray &id)
{
    return QByteArrayLiteral("v1 ") + id + QByteArrayLiteral(" fixture.so 00000000000000000000000000000000 01\n");
}

bool writeBinding(const QString &path, const QByteArray &content, QFileDevice::Permissions permissions)
{
    QFile file(path);
    if (!file.open(QIODevice::WriteOnly | QIODevice::NewOnly))
        return false;
    if (file.write(content) != content.size())
        return false;
    file.close();
    return file.setPermissions(permissions);
}

bool makeHardLink(const QString &target, const QString &linkPath)
{
    const auto encodedTarget = QFile::encodeName(target);
    const auto encodedLink = QFile::encodeName(linkPath);
    return ::link(encodedTarget.constData(), encodedLink.constData()) == 0;
}

// The v1 index schema is identified by these exact bytes in sqlite_master.
QByteArray expectedV1SchemaSql()
{
    return QByteArrayLiteral("CREATE TABLE certificates (id TEXT PRIMARY KEY NOT NULL CHECK (length(id) = 71"
                             " AND substr(id, 1, 7) = 'sha256:'"
                             " AND substr(id, 8) NOT GLOB '*[^0-9a-f]*')) WITHOUT ROWID");
}

QList<QByteArray> sortedIds(std::initializer_list<QByteArray> ids)
{
    QList<QByteArray> sorted(ids);
    std::sort(sorted.begin(), sorted.end());
    return sorted;
}

template<class Catalog>
QList<QByteArray> listPage(const Catalog &catalog, QByteArrayView after, quint32 limit, Error &error)
{
    QList<QByteArray> ids;
    error = catalog.list(after, limit, ids);
    return ids;
}

template<class Catalog>
QByteArray fetch(const Catalog &catalog, QByteArrayView id, Error &error)
{
    QByteArray der;
    error = catalog.get(id, der);
    return der;
}

class ReaderPin {
public:
    ReaderPin() = default;
    ReaderPin(const ReaderPin &) = delete;
    ReaderPin &operator=(const ReaderPin &) = delete;
    ~ReaderPin() { release(); }

    // A pinned read transaction in WAL mode keeps a read lock that blocks
    // changing the journal mode out of WAL. Nothing here waits or retries: the
    // refusal is decided by the lock alone.
    bool pin(const QString &path)
    {
        if (sqlite3_open_v2(path.toUtf8().constData(), &m_database, SQLITE_OPEN_READWRITE, nullptr)
                != SQLITE_OK
            || !m_database)
            return false;
        return sqlite3_exec(m_database, "BEGIN", nullptr, nullptr, nullptr) == SQLITE_OK
            && sqlite3_prepare_v2(m_database, "SELECT count(*) FROM sqlite_master", -1, &m_query,
                                  nullptr)
                == SQLITE_OK
            && sqlite3_step(m_query) == SQLITE_ROW;
    }

    bool holdsTransaction() const { return m_query != nullptr; }

    void release()
    {
        if (!m_database)
            return;
        if (m_query) {
            sqlite3_finalize(m_query);
            m_query = nullptr;
        }
        sqlite3_exec(m_database, "ROLLBACK", nullptr, nullptr, nullptr);
        sqlite3_close(m_database);
        m_database = nullptr;
    }

private:
    sqlite3 *m_database = nullptr;
    sqlite3_stmt *m_query = nullptr;
};

class Sandbox {
public:
    explicit Sandbox(const QString &tag)
        : m_root(QStringLiteral("/tmp/sfera-machine-catalog-") + tag + QStringLiteral("-XXXXXX"))
    {
    }

    bool prepare()
    {
        return m_root.isValid() && m_root.path().startsWith(QStringLiteral("/tmp/"))
            && QFile::setPermissions(m_root.path(), QFileDevice::ReadOwner | QFileDevice::WriteOwner
                                                          | QFileDevice::ExeOwner)
            && isPrivateDirectory(m_root.path()) && createPrivateDirectory(metadataDirectory())
            && createPrivateDirectory(certificatesDirectory());
    }

    QString path() const { return m_root.path(); }
    QString metadataDirectory() const { return m_root.filePath(QStringLiteral("metadata")); }
    QString certificatesDirectory() const { return m_root.filePath(QStringLiteral("certificates")); }
    QString databasePath() const
    {
        return m_root.filePath(QStringLiteral("metadata/catalog.sqlite3"));
    }

    QString certificatePath(const QByteArray &id) const
    {
        return m_root.filePath(QStringLiteral("certificates/") + QString::fromLatin1(id.mid(7))
                               + QStringLiteral(".der"));
    }

private:
    QTemporaryDir m_root;
};

QString bindingPath(const Sandbox &sandbox, const QByteArray &id)
{
    return sandbox.metadataDirectory() + QStringLiteral("/") + QString::fromLatin1(id.mid(7)) + QStringLiteral(".binding");
}
}

class MachineCatalogTest : public QObject {
    Q_OBJECT

private slots:
    void initTestCase()
    {
        caPem = readFixture(QStringLiteral("ca.pem"));
        clientPem = readFixture(QStringLiteral("client.pem"));
        nonSigningCaPem = readFixture(QStringLiteral("non-signing-ca.pem"));
        QVERIFY(!caPem.isEmpty());
        QVERIFY(!clientPem.isEmpty());
        QVERIFY(!nonSigningCaPem.isEmpty());

        caDer = derFromPem(caPem);
        clientDer = derFromPem(clientPem);
        nonSigningCaDer = derFromPem(nonSigningCaPem);
        QVERIFY(!caDer.isEmpty());
        QVERIFY(!clientDer.isEmpty());
        QVERIFY(!nonSigningCaDer.isEmpty());

        caId = catalogId(caDer);
        clientId = catalogId(clientDer);
        nonSigningCaId = catalogId(nonSigningCaDer);
        QVERIFY(caId != clientId);
        QVERIFY(caId != nonSigningCaId);
        QVERIFY(clientId != nonSigningCaId);
    }

    // VM only: the runner owns a fresh, traversable /tmp/sfera-access-XXXXXX
    // (0711) and its cleanup. Run this slot as owner, then as a different
    // existing UID with the same SFERA_ACCESS_DIR and SFERA_ACCESS_ROLE=client.
    void crossUidCatalogAccess()
    {
        const auto role = qgetenv("SFERA_ACCESS_ROLE");
        const auto root = qEnvironmentVariable("SFERA_ACCESS_DIR");
        if (role.isEmpty() && root.isEmpty())
            QSKIP("Requires a dedicated VM fixture with two unprivileged UIDs");
        QVERIFY(role == "owner" || role == "client");
        QVERIFY(::geteuid() != 0 && ::getuid() == ::geteuid());
        QVERIFY(QRegularExpression(QStringLiteral("\\A/tmp/sfera-access-[a-zA-Z0-9_-]+\\z"))
                    .match(root).hasMatch());
        struct stat parent {};
        QVERIFY(::lstat(QFile::encodeName(root).constData(), &parent) == 0);
        QVERIFY(S_ISDIR(parent.st_mode) && (parent.st_mode & 07777) == 0711 && parent.st_uid != 0);
        const auto metadata = root + QStringLiteral("/metadata");
        const auto certificates = root + QStringLiteral("/certificates");
        const auto index = metadata + QStringLiteral("/catalog.sqlite3");
        const auto journal = index + QStringLiteral("-journal");
        const auto der = certificates + '/' + QString::fromLatin1(caId.mid(7)) + QStringLiteral(".der");
        const auto ready = root + QStringLiteral("/ready");
        if (role == "owner") {
            QCOMPARE(parent.st_uid, ::geteuid());
            QVERIFY(QDir(root).isEmpty(QDir::AllEntries | QDir::Hidden | QDir::System | QDir::NoDotAndDotDot));
            QVERIFY(createPrivateDirectory(metadata));
            QVERIFY(createPrivateDirectory(certificates));
            MachineCatalog catalog(metadata, certificates);
            QByteArray id;
            QCOMPARE(catalog.importCertificate(caPem, id), Error::None);
            QCOMPARE(id, caId);
            // Retain a real SQLite sidecar for the second UID without a live writer.
            QVERIFY(execSql(index, "PRAGMA journal_mode=PERSIST; BEGIN IMMEDIATE;"
                                   " DELETE FROM certificates; ROLLBACK"));
            for (const auto &path : {index, journal, der}) {
                QVERIFY(isPrivateRegularFile(path));
                QVERIFY(QFileInfo(path).size() > 0);
            }
            QFile marker(ready);
            QVERIFY(marker.open(QIODevice::WriteOnly | QIODevice::NewOnly));
            QCOMPARE(marker.write(caId), caId.size());
            QVERIFY(marker.flush());
            QVERIFY(marker.setPermissions(QFileDevice::ReadOwner | QFileDevice::ReadGroup | QFileDevice::ReadOther));
            return;
        }

        QVERIFY(parent.st_uid != ::geteuid());
        struct stat info {};
        QVERIFY(::lstat(QFile::encodeName(ready).constData(), &info) == 0);
        QVERIFY(S_ISREG(info.st_mode) && info.st_uid == parent.st_uid && info.st_size == caId.size());
        QFile marker(ready);
        QVERIFY(marker.open(QIODevice::ReadOnly));
        QVERIFY(marker.readAll() == caId);
        for (const auto &path : {metadata, certificates}) {
            const auto name = QFile::encodeName(path);
            QVERIFY(::lstat(name.constData(), &info) == 0);
            QVERIFY(S_ISDIR(info.st_mode) && info.st_uid == parent.st_uid && (info.st_mode & 07777) == 0700);
            for (const int mode : {R_OK, W_OK, X_OK})
                QVERIFY(::access(name.constData(), mode) == -1 && errno == EACCES);
        }
        for (const auto &path : {index, journal, der}) {
            for (const int mode : {O_RDONLY, O_WRONLY}) {
                const auto name = QFile::encodeName(path);
                const int fd = ::open(name.constData(), mode | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
                const int error = errno;
                if (fd >= 0)
                    ::close(fd);
                QVERIFY(fd == -1 && error == EACCES);
            }
        }
    }

    void importAcceptsPemAndDerUnderTheSameIdentifier()
    {
        Sandbox sandbox(QStringLiteral("import"));
        QVERIFY(sandbox.prepare());
        MachineCatalog catalog(sandbox.metadataDirectory(), sandbox.certificatesDirectory());

        QByteArray id;
        Error error = catalog.importCertificate(caPem, id);
        QVERIFY2(error == Error::None, errorName(error));
        QCOMPARE(id, caId);

        QByteArray second;
        error = catalog.importCertificate(caDer, second);
        QVERIFY2(error == Error::None, errorName(error));
        QCOMPARE(second, caId);

        QList<QByteArray> ids;
        error = catalog.list(QByteArray(), 128, ids);
        QVERIFY2(error == Error::None, errorName(error));
        QCOMPARE(ids, (QList<QByteArray>{caId}));
        QCOMPARE(fetch(catalog, caId, error), caDer);
        QVERIFY2(error == Error::None, errorName(error));

        QVERIFY(isPrivateRegularFile(sandbox.databasePath()));
        QVERIFY(isPrivateRegularFile(sandbox.certificatePath(caId)));
        QCOMPARE(userVersion(sandbox.databasePath()), 1);
        QCOMPARE(schemaObjectCount(sandbox.databasePath()), 1);
        QByteArray value;
        QVERIFY(queryValue(sandbox.databasePath(), "SELECT sql FROM sqlite_master", value));
        QCOMPARE(value, expectedV1SchemaSql());
        QVERIFY(queryValue(sandbox.databasePath(), "SELECT id FROM certificates WHERE "
                           "(SELECT count(*) FROM certificates) = 1", value));
        QVERIFY(value == caId);
        QCOMPARE(entryNames(sandbox.metadataDirectory()), QStringList{QStringLiteral("catalog.sqlite3")});
        QCOMPARE(entryNames(sandbox.certificatesDirectory()),
                 QStringList{QString::fromLatin1(caId.mid(7)) + QStringLiteral(".der")});
        QFile stored(sandbox.certificatePath(caId));
        QVERIFY(stored.open(QIODevice::ReadOnly));
        QVERIFY(stored.readAll() == caDer);
    }

    void reopenKeepsListedCertificates()
    {
        Sandbox sandbox(QStringLiteral("reopen"));
        QVERIFY(sandbox.prepare());
        {
            MachineCatalog catalog(sandbox.metadataDirectory(), sandbox.certificatesDirectory());
            QByteArray id;
            Error error = catalog.importCertificate(caPem, id);
            QVERIFY2(error == Error::None, errorName(error));
            error = catalog.importCertificate(clientPem, id);
            QVERIFY2(error == Error::None, errorName(error));
        }

        MachineCatalog reopened(sandbox.metadataDirectory(), sandbox.certificatesDirectory());
        Error error = Error::None;
        const auto ids = listPage(reopened, QByteArray(), 128, error);
        QVERIFY2(error == Error::None, errorName(error));
        QCOMPARE(ids, sortedIds({caId, clientId}));
        QCOMPARE(fetch(reopened, caId, error), caDer);
        QVERIFY2(error == Error::None, errorName(error));
        QCOMPARE(fetch(reopened, clientId, error), clientDer);
        QVERIFY2(error == Error::None, errorName(error));
    }

    void keepsCatalogRootsIndependent()
    {
        Sandbox first(QStringLiteral("roots-first"));
        Sandbox second(QStringLiteral("roots-second"));
        QVERIFY(first.prepare());
        QVERIFY(second.prepare());
        QVERIFY(first.path() != second.path());
        MachineCatalog one(first.metadataDirectory(), first.certificatesDirectory());
        MachineCatalog two(second.metadataDirectory(), second.certificatesDirectory());

        QByteArray id;
        Error error = one.importCertificate(caPem, id);
        QVERIFY2(error == Error::None, errorName(error));

        const auto secondIds = listPage(two, QByteArray(), 128, error);
        QVERIFY2(error == Error::None, errorName(error));
        QVERIFY(secondIds.isEmpty());
        QVERIFY(fetch(two, caId, error).isEmpty());
        QVERIFY2(error == Error::NotFound, errorName(error));

        error = two.importCertificate(clientPem, id);
        QVERIFY2(error == Error::None, errorName(error));
        QCOMPARE(listPage(one, QByteArray(), 128, error), (QList<QByteArray>{caId}));
        QVERIFY2(error == Error::None, errorName(error));
        QCOMPARE(listPage(two, QByteArray(), 128, error), (QList<QByteArray>{clientId}));
        QVERIFY2(error == Error::None, errorName(error));
    }

    void listsExactPagesInAsciiOrder()
    {
        Sandbox sandbox(QStringLiteral("pages"));
        QVERIFY(sandbox.prepare());
        MachineCatalog catalog(sandbox.metadataDirectory(), sandbox.certificatesDirectory());
        QByteArray id;
        Error error = catalog.importCertificate(nonSigningCaPem, id);
        QVERIFY2(error == Error::None, errorName(error));
        error = catalog.importCertificate(caPem, id);
        QVERIFY2(error == Error::None, errorName(error));
        error = catalog.importCertificate(clientPem, id);
        QVERIFY2(error == Error::None, errorName(error));

        const auto order = sortedIds({caId, clientId, nonSigningCaId});
        QVERIFY(order.at(0) != order.at(1));
        QVERIFY(order.at(1) != order.at(2));

        auto page = listPage(catalog, QByteArray(), 1, error);
        QVERIFY2(error == Error::None, errorName(error));
        QCOMPARE(page, (QList<QByteArray>{order.at(0)}));

        page = listPage(catalog, order.at(0), 1, error);
        QVERIFY2(error == Error::None, errorName(error));
        QCOMPARE(page, (QList<QByteArray>{order.at(1)}));

        page = listPage(catalog, order.at(1), 1, error);
        QVERIFY2(error == Error::None, errorName(error));
        QCOMPARE(page, (QList<QByteArray>{order.at(2)}));

        page = listPage(catalog, order.at(2), 1, error);
        QVERIFY2(error == Error::None, errorName(error));
        QVERIFY(page.isEmpty());

        page = listPage(catalog, QByteArray(), 2, error);
        QVERIFY2(error == Error::None, errorName(error));
        QCOMPARE(page, (QList<QByteArray>{order.at(0), order.at(1)}));

        page = listPage(catalog, order.at(1), 2, error);
        QVERIFY2(error == Error::None, errorName(error));
        QCOMPARE(page, (QList<QByteArray>{order.at(2)}));

        page = listPage(catalog, QByteArray(), 3, error);
        QVERIFY2(error == Error::None, errorName(error));
        QCOMPARE(page, order);

        page = listPage(catalog, QByteArray(), 128, error);
        QVERIFY2(error == Error::None, errorName(error));
        QCOMPARE(page, order);

        for (const char nibble : {'0', 'f'}) {
            const auto boundary = QByteArrayLiteral("sha256:") + QByteArray(64, nibble);
            QList<QByteArray> expected;
            for (const auto &entry : order) {
                if (entry > boundary)
                    expected.append(entry);
            }
            page = listPage(catalog, boundary, 128, error);
            QVERIFY2(error == Error::None, errorName(error));
            QCOMPARE(page, expected);
        }
    }

    void keepsDeletedIdentifierAsAListBoundary()
    {
        Sandbox sandbox(QStringLiteral("deleted-cursor"));
        QVERIFY(sandbox.prepare());
        MachineCatalog catalog(sandbox.metadataDirectory(), sandbox.certificatesDirectory());
        QByteArray id;
        Error error = catalog.importCertificate(caPem, id);
        QVERIFY2(error == Error::None, errorName(error));
        error = catalog.importCertificate(clientPem, id);
        QVERIFY2(error == Error::None, errorName(error));
        error = catalog.importCertificate(nonSigningCaPem, id);
        QVERIFY2(error == Error::None, errorName(error));

        const auto order = sortedIds({caId, clientId, nonSigningCaId});
        error = catalog.remove(order.at(1));
        QVERIFY2(error == Error::None, errorName(error));
        QVERIFY(fetch(catalog, order.at(1), error).isEmpty());
        QVERIFY2(error == Error::NotFound, errorName(error));

        auto page = listPage(catalog, order.at(1), 128, error);
        QVERIFY2(error == Error::None, errorName(error));
        QCOMPARE(page, (QList<QByteArray>{order.at(2)}));

        page = listPage(catalog, QByteArray(), 128, error);
        QVERIFY2(error == Error::None, errorName(error));
        QCOMPARE(page, (QList<QByteArray>{order.at(0), order.at(2)}));

        error = catalog.remove(order.at(1));
        QVERIFY2(error == Error::NotFound, errorName(error));
    }

    void removeDropsRecordAndStoredCertificate()
    {
        Sandbox sandbox(QStringLiteral("remove"));
        QVERIFY(sandbox.prepare());
        MachineCatalog catalog(sandbox.metadataDirectory(), sandbox.certificatesDirectory());
        QByteArray id;
        Error error = catalog.importCertificate(caPem, id);
        QVERIFY2(error == Error::None, errorName(error));
        error = catalog.importCertificate(clientPem, id);
        QVERIFY2(error == Error::None, errorName(error));

        error = catalog.remove(caId);
        QVERIFY2(error == Error::None, errorName(error));
        QVERIFY(!QFileInfo(sandbox.certificatePath(caId)).exists());
        QVERIFY(fetch(catalog, caId, error).isEmpty());
        QVERIFY2(error == Error::NotFound, errorName(error));
        QCOMPARE(listPage(catalog, QByteArray(), 128, error), (QList<QByteArray>{clientId}));
        QVERIFY2(error == Error::None, errorName(error));
        QCOMPARE(fetch(catalog, clientId, error), clientDer);
        QVERIFY2(error == Error::None, errorName(error));

        error = catalog.remove(caId);
        QVERIFY2(error == Error::NotFound, errorName(error));
        QCOMPARE(listPage(catalog, QByteArray(), 128, error), (QList<QByteArray>{clientId}));
        QVERIFY2(error == Error::None, errorName(error));
    }

    void keepsFileWithoutIndexRecordInvisible()
    {
        Sandbox sandbox(QStringLiteral("orphan"));
        QVERIFY(sandbox.prepare());
        MachineCatalog catalog(sandbox.metadataDirectory(), sandbox.certificatesDirectory());

        const auto orphanPath = sandbox.certificatePath(clientId);
        QFile orphan(orphanPath);
        QVERIFY(orphan.open(QIODevice::WriteOnly | QIODevice::Truncate));
        QCOMPARE(orphan.write(clientDer), static_cast<qint64>(clientDer.size()));
        orphan.close();

        Error error = Error::None;
        QVERIFY(listPage(catalog, QByteArray(), 128, error).isEmpty());
        QVERIFY2(error == Error::None, errorName(error));
        QVERIFY(fetch(catalog, clientId, error).isEmpty());
        QVERIFY2(error == Error::NotFound, errorName(error));
        error = catalog.remove(clientId);
        QVERIFY2(error == Error::NotFound, errorName(error));
        QVERIFY(QFileInfo(orphanPath).isFile());

        QByteArray id;
        error = catalog.importCertificate(clientPem, id);
        QVERIFY2(error == Error::None, errorName(error));
        QCOMPARE(id, clientId);
        QCOMPARE(listPage(catalog, QByteArray(), 128, error), (QList<QByteArray>{clientId}));
        QVERIFY2(error == Error::None, errorName(error));
        QCOMPARE(fetch(catalog, clientId, error), clientDer);
        QVERIFY2(error == Error::None, errorName(error));
        QFile stored(orphanPath);
        QVERIFY(stored.open(QIODevice::ReadOnly));
        QCOMPARE(stored.readAll(), clientDer);
        stored.close();
    }

    void reportsIndexedMissingOrCorruptCertificateAsFailure()
    {
        Sandbox sandbox(QStringLiteral("integrity"));
        QVERIFY(sandbox.prepare());
        MachineCatalog catalog(sandbox.metadataDirectory(), sandbox.certificatesDirectory());
        QByteArray id;
        Error error = catalog.importCertificate(caPem, id);
        QVERIFY2(error == Error::None, errorName(error));
        error = catalog.importCertificate(clientPem, id);
        QVERIFY2(error == Error::None, errorName(error));

        QVERIFY(QFile::remove(sandbox.certificatePath(caId)));
        QVERIFY(fetch(catalog, caId, error).isEmpty());
        QVERIFY2(error == Error::Failed, errorName(error));

        const auto garbage = QByteArrayLiteral("not a certificate");
        QFile corrupt(sandbox.certificatePath(clientId));
        QVERIFY(corrupt.open(QIODevice::WriteOnly | QIODevice::Truncate));
        QCOMPARE(corrupt.write(garbage), static_cast<qint64>(garbage.size()));
        corrupt.close();
        QVERIFY(fetch(catalog, clientId, error).isEmpty());
        QVERIFY2(error == Error::Failed, errorName(error));

        QFile mismatched(sandbox.certificatePath(clientId));
        QVERIFY(mismatched.open(QIODevice::WriteOnly | QIODevice::Truncate));
        QCOMPARE(mismatched.write(nonSigningCaDer), static_cast<qint64>(nonSigningCaDer.size()));
        mismatched.close();
        QVERIFY(fetch(catalog, clientId, error).isEmpty());
        QVERIFY2(error == Error::Failed, errorName(error));

        QCOMPARE(listPage(catalog, QByteArray(), 128, error), sortedIds({caId, clientId}));
        QVERIFY2(error == Error::None, errorName(error));
    }

    void removeRefusesIntegrityViolationsAndKeepsRecords()
    {
        Sandbox sandbox(QStringLiteral("remove-integrity"));
        QVERIFY(sandbox.prepare());
        MachineCatalog catalog(sandbox.metadataDirectory(), sandbox.certificatesDirectory());
        QByteArray id;
        Error error = catalog.importCertificate(caPem, id);
        QVERIFY2(error == Error::None, errorName(error));
        error = catalog.importCertificate(clientPem, id);
        QVERIFY2(error == Error::None, errorName(error));
        error = catalog.importCertificate(nonSigningCaPem, id);
        QVERIFY2(error == Error::None, errorName(error));
        const auto all = sortedIds({caId, clientId, nonSigningCaId});

        QVERIFY(QFile::remove(sandbox.certificatePath(caId)));
        error = catalog.remove(caId);
        QVERIFY2(error == Error::Failed, errorName(error));

        const auto garbage = QByteArrayLiteral("not a certificate");
        QFile corrupt(sandbox.certificatePath(clientId));
        QVERIFY(corrupt.open(QIODevice::WriteOnly | QIODevice::Truncate));
        QCOMPARE(corrupt.write(garbage), static_cast<qint64>(garbage.size()));
        corrupt.close();
        error = catalog.remove(clientId);
        QVERIFY2(error == Error::Failed, errorName(error));

        const auto outside = sandbox.path() + QStringLiteral("/copy.der");
        QVERIFY(QFile::rename(sandbox.certificatePath(nonSigningCaId), outside));
        QVERIFY(createSymlink(outside, sandbox.certificatePath(nonSigningCaId)));
        QVERIFY(QFileInfo(sandbox.certificatePath(nonSigningCaId)).isSymLink());
        error = catalog.remove(nonSigningCaId);
        QVERIFY2(error == Error::Failed, errorName(error));

        QCOMPARE(listPage(catalog, QByteArray(), 128, error), all);
        QVERIFY2(error == Error::None, errorName(error));
        for (const auto &integrityId : all) {
            QVERIFY(fetch(catalog, integrityId, error).isEmpty());
            QVERIFY2(error == Error::Failed, errorName(error));
        }
        QVERIFY(QFileInfo(outside).isFile());
    }

    void failsConflictingBytesForAnExistingIdentifier()
    {
        Sandbox sandbox(QStringLiteral("conflict"));
        QVERIFY(sandbox.prepare());
        MachineCatalog catalog(sandbox.metadataDirectory(), sandbox.certificatesDirectory());
        QByteArray id;
        Error error = catalog.importCertificate(caPem, id);
        QVERIFY2(error == Error::None, errorName(error));

        QFile stored(sandbox.certificatePath(caId));
        QVERIFY(stored.open(QIODevice::WriteOnly | QIODevice::Truncate));
        QCOMPARE(stored.write(clientDer), static_cast<qint64>(clientDer.size()));
        stored.close();

        QByteArray second;
        error = catalog.importCertificate(caPem, second);
        QVERIFY2(error == Error::Failed, errorName(error));
        QCOMPARE(listPage(catalog, QByteArray(), 128, error), (QList<QByteArray>{caId}));
        QVERIFY2(error == Error::None, errorName(error));
        QFile preserved(sandbox.certificatePath(caId));
        QVERIFY(preserved.open(QIODevice::ReadOnly));
        QCOMPARE(preserved.readAll(), clientDer);
    }

    void rejectsUnsupportedCatalogVersion()
    {
        Sandbox sandbox(QStringLiteral("version"));
        QVERIFY(sandbox.prepare());
        {
            MachineCatalog catalog(sandbox.metadataDirectory(), sandbox.certificatesDirectory());
            QByteArray id;
            const auto error = catalog.importCertificate(caPem, id);
            QVERIFY2(error == Error::None, errorName(error));
        }
        QVERIFY(QFileInfo(sandbox.databasePath()).isFile());
        QVERIFY(setUserVersion(sandbox.databasePath(), 2));

        MachineCatalog catalog(sandbox.metadataDirectory(), sandbox.certificatesDirectory());
        Error error = Error::None;
        listPage(catalog, QByteArray(), 128, error);
        QVERIFY2(error == Error::StorageUnavailable, errorName(error));
        QByteArray id;
        error = catalog.importCertificate(clientPem, id);
        QVERIFY2(error == Error::StorageUnavailable, errorName(error));
        QVERIFY(!QFileInfo(sandbox.certificatePath(clientId)).exists());
        QVERIFY(QFileInfo(sandbox.certificatePath(caId)).isFile());
    }

    void refusesTriggerThatHidesIndexChanges()
    {
        Sandbox sandbox(QStringLiteral("trigger"));
        QVERIFY(sandbox.prepare());
        {
            MachineCatalog catalog(sandbox.metadataDirectory(), sandbox.certificatesDirectory());
            QByteArray id;
            const auto error = catalog.importCertificate(caPem, id);
            QVERIFY2(error == Error::None, errorName(error));
            QCOMPARE(id, caId);
        }
        QVERIFY(QFileInfo(sandbox.databasePath()).isFile());
        // The name starts with "sqlite", so a name-only schema filter can miss
        // a trigger that silently drops every new index row after the insert.
        QVERIFY(execSql(sandbox.databasePath(),
                        QByteArrayLiteral("CREATE TRIGGER sqliteBackup AFTER INSERT ON certificates "
                                          "BEGIN DELETE FROM certificates WHERE id = NEW.id; END")));

        MachineCatalog catalog(sandbox.metadataDirectory(), sandbox.certificatesDirectory());
        QByteArray id;
        Error error = catalog.importCertificate(clientPem, id);
        QVERIFY2(error == Error::StorageUnavailable, errorName(error));

        QList<QByteArray> ids;
        error = catalog.list(QByteArray(), 128, ids);
        QVERIFY2(error == Error::StorageUnavailable, errorName(error));

        QVERIFY(!QFileInfo(sandbox.certificatePath(clientId)).exists());
        QVERIFY(QFileInfo(sandbox.certificatePath(caId)).isFile());
    }

    void refusesEmptyWalInitializationWhileReaderPinsDatabase()
    {
        Sandbox sandbox(QStringLiteral("v0-pinned"));
        QVERIFY(sandbox.prepare());
        QVERIFY(createEmptyWalDatabase(sandbox.databasePath()));
        QByteArray mode;
        QVERIFY(queryValue(sandbox.databasePath(), "PRAGMA journal_mode", mode));
        QCOMPARE(mode, QByteArrayLiteral("wal"));
        QCOMPARE(userVersion(sandbox.databasePath()), 0);
        QCOMPARE(schemaObjectCount(sandbox.databasePath()), 0);

        ReaderPin reader;
        QVERIFY(reader.pin(sandbox.databasePath()));
        QVERIFY(reader.holdsTransaction());

        MachineCatalog catalog(sandbox.metadataDirectory(), sandbox.certificatesDirectory());
        QList<QByteArray> ids;
        Error error = catalog.list(QByteArray(), 128, ids);
        QVERIFY2(error == Error::StorageUnavailable, errorName(error));

        QByteArray id;
        error = catalog.importCertificate(caPem, id);
        QVERIFY2(error == Error::StorageUnavailable, errorName(error));

        QCOMPARE(userVersion(sandbox.databasePath()), 0);
        QCOMPARE(schemaObjectCount(sandbox.databasePath()), 0);

        reader.release();
        QCOMPARE(userVersion(sandbox.databasePath()), 0);
        QCOMPARE(schemaObjectCount(sandbox.databasePath()), 0);

        QVERIFY(listPage(catalog, QByteArray(), 128, error).isEmpty());
        QVERIFY2(error == Error::None, errorName(error));

        error = catalog.importCertificate(caPem, id);
        QVERIFY2(error == Error::None, errorName(error));
        QCOMPARE(id, caId);
        QCOMPARE(userVersion(sandbox.databasePath()), 1);
        QCOMPARE(listPage(catalog, QByteArray(), 128, error), (QList<QByteArray>{caId}));
        QVERIFY2(error == Error::None, errorName(error));
        QCOMPARE(fetch(catalog, caId, error), caDer);
        QVERIFY2(error == Error::None, errorName(error));
    }

    void refusesInvalidCertificatesWithoutChangingState()
    {
        Sandbox sandbox(QStringLiteral("invalid-cert"));
        QVERIFY(sandbox.prepare());
        MachineCatalog catalog(sandbox.metadataDirectory(), sandbox.certificatesDirectory());
        QByteArray id;
        Error error = catalog.importCertificate(caPem, id);
        QVERIFY2(error == Error::None, errorName(error));

        const auto privateKey =
            QByteArrayLiteral("-----BEGIN PRIVATE KEY-----\nAA==\n-----END PRIVATE KEY-----\n");
        const auto indexBefore = fileDigest(sandbox.databasePath());
        QVERIFY(!indexBefore.isEmpty());
        const auto derDigest = QCryptographicHash::hash(caDer, QCryptographicHash::Sha256);
        const auto clientPkcs12 = pkcs12CertificateOnly(clientPem);
        QVERIFY(!clientPkcs12.isEmpty());
        const QList<QByteArray> invalid{
            caPem + clientPem,
            privateKey,
            caPem + privateKey,
            clientPkcs12,
            caDer + clientDer,
            caDer + '\0',
            caDer.chopped(1),
            QByteArrayLiteral("-----BEGIN CERTIFICATE-----END CERTIFICATE-----"),
        };
        for (const auto &input : invalid) {
            QByteArray rejected;
            error = catalog.importCertificate(input, rejected);
            QVERIFY2(error == Error::InvalidCertificate, errorName(error));
            QVERIFY(rejected.isEmpty());
            QVERIFY(entryNames(sandbox.metadataDirectory()) == QStringList{QStringLiteral("catalog.sqlite3")});
            QVERIFY(entryNames(sandbox.certificatesDirectory())
                    == QStringList{QFileInfo(sandbox.certificatePath(caId)).fileName()});
            QVERIFY(fileDigest(sandbox.databasePath()) == indexBefore);
            QVERIFY(fileDigest(sandbox.certificatePath(caId)) == derDigest);
        }

        QCOMPARE(listPage(catalog, QByteArray(), 128, error), (QList<QByteArray>{caId}));
        QVERIFY2(error == Error::None, errorName(error));
        QCOMPARE(fetch(catalog, caId, error), caDer);
        QVERIFY2(error == Error::None, errorName(error));
    }

    void rejectsInvalidArguments()
    {
        Sandbox sandbox(QStringLiteral("invalid-args"));
        QVERIFY(sandbox.prepare());
        MachineCatalog catalog(sandbox.metadataDirectory(), sandbox.certificatesDirectory());
        QByteArray id;
        Error error = catalog.importCertificate(caPem, id);
        QVERIFY2(error == Error::None, errorName(error));

        QList<QByteArray> ids;
        error = catalog.list(QByteArray(), 0, ids);
        QVERIFY2(error == Error::InvalidInput, errorName(error));
        ids.clear();
        error = catalog.list(QByteArray(), 129, ids);
        QVERIFY2(error == Error::InvalidInput, errorName(error));

        const QList<QByteArray> boundaries{
            QByteArrayLiteral("sha256:nothex"),
            caId.toUpper(),
            caId.chopped(1),
        };
        for (const auto &boundary : boundaries) {
            ids.clear();
            error = catalog.list(boundary, 10, ids);
            QVERIFY2(error == Error::InvalidInput, errorName(error));
        }

        QByteArray oversized = caPem;
        oversized.resize(16 * 1024 * 1024 + 1, ' ');
        error = catalog.importCertificate(oversized, id);
        QVERIFY2(error == Error::InvalidInput, errorName(error));

        for (const auto &invalid : {caId.toUpper(), caId.chopped(1)}) {
            QByteArray der;
            error = catalog.get(invalid, der);
            QVERIFY2(error == Error::InvalidInput, errorName(error));
            error = catalog.remove(invalid);
            QVERIFY2(error == Error::InvalidInput, errorName(error));
        }

        QVERIFY(fetch(catalog, clientId, error).isEmpty());
        QVERIFY2(error == Error::NotFound, errorName(error));
        error = catalog.remove(clientId);
        QVERIFY2(error == Error::NotFound, errorName(error));

        QCOMPARE(listPage(catalog, QByteArray(), 128, error), (QList<QByteArray>{caId}));
        QVERIFY2(error == Error::None, errorName(error));
        QCOMPARE(fetch(catalog, caId, error), caDer);
        QVERIFY2(error == Error::None, errorName(error));
    }

    void refusesUnsafeDirectories()
    {
        Sandbox sandbox(QStringLiteral("unsafe-dirs"));
        QVERIFY(sandbox.prepare());
        const auto owner = QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ExeOwner;
        const auto wide = owner | QFileDevice::ReadGroup | QFileDevice::ExeGroup
            | QFileDevice::ReadOther | QFileDevice::ExeOther;

        QVERIFY(QFile::setPermissions(sandbox.metadataDirectory(), wide));
        {
            MachineCatalog catalog(sandbox.metadataDirectory(), sandbox.certificatesDirectory());
            QByteArray id;
            const auto error = catalog.importCertificate(caPem, id);
            QVERIFY2(error == Error::StorageUnavailable, errorName(error));
        }
        QVERIFY(QFile::setPermissions(sandbox.metadataDirectory(), owner));
        {
            MachineCatalog catalog(sandbox.metadataDirectory(), sandbox.certificatesDirectory());
            Error error = Error::None;
            const auto ids = listPage(catalog, QByteArray(), 128, error);
            QVERIFY2(error == Error::None, errorName(error));
            QVERIFY(ids.isEmpty());
        }

        QVERIFY(QFile::setPermissions(sandbox.certificatesDirectory(), wide));
        {
            MachineCatalog catalog(sandbox.metadataDirectory(), sandbox.certificatesDirectory());
            QByteArray id;
            const auto error = catalog.importCertificate(caPem, id);
            QVERIFY2(error == Error::StorageUnavailable, errorName(error));
        }
        QVERIFY(QFile::setPermissions(sandbox.certificatesDirectory(), owner));
        {
            MachineCatalog catalog(sandbox.metadataDirectory(), sandbox.certificatesDirectory());
            Error error = Error::None;
            const auto ids = listPage(catalog, QByteArray(), 128, error);
            QVERIFY2(error == Error::None, errorName(error));
            QVERIFY(ids.isEmpty());
            QVERIFY(fetch(catalog, caId, error).isEmpty());
            QVERIFY2(error == Error::NotFound, errorName(error));
        }

        const auto realDirectory = sandbox.path() + QStringLiteral("/certificates-real");
        QVERIFY(createPrivateDirectory(realDirectory));
        QVERIFY(QDir().rmdir(sandbox.certificatesDirectory()));
        QVERIFY(createSymlink(realDirectory, sandbox.certificatesDirectory()));
        QVERIFY(QFileInfo(sandbox.certificatesDirectory()).isSymLink());
        {
            MachineCatalog catalog(sandbox.metadataDirectory(), sandbox.certificatesDirectory());
            QByteArray id;
            const auto error = catalog.importCertificate(clientPem, id);
            QVERIFY2(error == Error::StorageUnavailable, errorName(error));
        }
    }

    void refusesAliasedRootsAndSymlinkedIndex()
    {
        Sandbox sandbox(QStringLiteral("index-boundary"));
        QVERIFY(sandbox.prepare());
        const auto metadata = sandbox.metadataDirectory();
        MachineCatalog aliased(metadata, metadata + QStringLiteral("/."));
        QByteArray id;
        QCOMPARE(aliased.importCertificate(caPem, id), Error::StorageUnavailable);
        QVERIFY(entryNames(metadata).isEmpty());

        MachineCatalog catalog(metadata, sandbox.certificatesDirectory());
        QCOMPARE(catalog.importCertificate(caPem, id), Error::None);
        const auto original = sandbox.path() + QStringLiteral("/original.sqlite3");
        QVERIFY(QFile::rename(sandbox.databasePath(), original));
        const auto digest = fileDigest(original);
        QVERIFY(!digest.isEmpty());
        QVERIFY(createSymlink(original, sandbox.databasePath()));
        QList<QByteArray> page{caId};
        QCOMPARE(catalog.list({}, 128, page), Error::StorageUnavailable);
        QCOMPARE(page, (QList<QByteArray>{caId}));
        QCOMPARE(catalog.importCertificate(clientPem, id), Error::StorageUnavailable);
        QCOMPARE(catalog.remove(caId), Error::StorageUnavailable);
        QVERIFY(QFileInfo(sandbox.databasePath()).isSymLink());
        QVERIFY(fileDigest(original) == digest);
        QVERIFY(!QFileInfo::exists(sandbox.certificatePath(clientId)));
        QVERIFY(fileDigest(sandbox.certificatePath(caId)) == QCryptographicHash::hash(caDer, QCryptographicHash::Sha256));
    }

    void refusesSymlinkedCertificateFile()
    {
        Sandbox sandbox(QStringLiteral("unsafe-leaf"));
        QVERIFY(sandbox.prepare());
        MachineCatalog catalog(sandbox.metadataDirectory(), sandbox.certificatesDirectory());
        QByteArray id;
        Error error = catalog.importCertificate(caPem, id);
        QVERIFY2(error == Error::None, errorName(error));

        const auto stored = sandbox.certificatePath(caId);
        const auto outside = sandbox.path() + QStringLiteral("/copy.der");
        QVERIFY(QFile::rename(stored, outside));
        QVERIFY(createSymlink(outside, stored));
        QVERIFY(QFileInfo(stored).isSymLink());

        QVERIFY(fetch(catalog, caId, error).isEmpty());
        QVERIFY2(error == Error::Failed, errorName(error));
        QCOMPARE(listPage(catalog, QByteArray(), 128, error), (QList<QByteArray>{caId}));
        QVERIFY2(error == Error::None, errorName(error));
    }

    void rejectsByteSchemaDriftWithoutMutatingFile()
    {
        Sandbox sandbox(QStringLiteral("schema-drift"));
        QVERIFY(sandbox.prepare());
        auto driftedSql = expectedV1SchemaSql();
        driftedSql.replace("id TEXT", "id  TEXT");
        QVERIFY(execSql(sandbox.databasePath(), "PRAGMA user_version = 1; " + driftedSql,
                        SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE));
        QByteArray sql;
        const auto query = QByteArrayLiteral("SELECT sql FROM sqlite_master WHERE name = 'certificates'");
        QVERIFY(queryValue(sandbox.databasePath(), query, sql));
        QCOMPARE(sql, driftedSql);
        QVERIFY(sql != expectedV1SchemaSql());

        MachineCatalog catalog(sandbox.metadataDirectory(), sandbox.certificatesDirectory());
        QList<QByteArray> ids;
        QCOMPARE(catalog.list({}, 128, ids), Error::StorageUnavailable);
        QByteArray id;
        QCOMPARE(catalog.importCertificate(clientPem, id), Error::StorageUnavailable);
        QByteArray der;
        QCOMPARE(catalog.get(caId, der), Error::StorageUnavailable);
        QCOMPARE(catalog.remove(caId), Error::StorageUnavailable);
        QVERIFY(!QFileInfo::exists(sandbox.certificatePath(clientId)));
        QVERIFY(queryValue(sandbox.databasePath(), query, sql));
        QCOMPARE(sql, driftedSql);
        QCOMPARE(userVersion(sandbox.databasePath()), 1);
        QCOMPARE(schemaObjectCount(sandbox.databasePath()), 1);
    }

    void leavesConflictingUnindexedLeafUntouched()
    {
        Sandbox sandbox(QStringLiteral("orphan-mismatch"));
        QVERIFY(sandbox.prepare());
        QFile orphan(sandbox.certificatePath(clientId));
        QVERIFY(orphan.open(QIODevice::WriteOnly | QIODevice::Truncate));
        QCOMPARE(orphan.write(nonSigningCaDer), static_cast<qint64>(nonSigningCaDer.size()));
        orphan.close();

        MachineCatalog catalog(sandbox.metadataDirectory(), sandbox.certificatesDirectory());
        QByteArray id;
        Error error = catalog.importCertificate(clientPem, id);
        QVERIFY2(error == Error::Failed, errorName(error));

        QFile untouched(sandbox.certificatePath(clientId));
        QVERIFY(untouched.open(QIODevice::ReadOnly));
        QCOMPARE(untouched.readAll(), nonSigningCaDer);
        QList<QByteArray> ids;
        error = catalog.list(QByteArray(), 128, ids);
        QVERIFY2(error == Error::None, errorName(error));
        QVERIFY(ids.isEmpty());
        QVERIFY(fetch(catalog, clientId, error).isEmpty());
        QVERIFY2(error == Error::NotFound, errorName(error));

    }

    void failedIndexCommitPreservesMembershipAndAllowsRecovery()
    {
        Sandbox sandbox(QStringLiteral("commit-busy"));
        QVERIFY(sandbox.prepare());
        MachineCatalog catalog(sandbox.metadataDirectory(), sandbox.certificatesDirectory());
        QByteArray id;
        QCOMPARE(catalog.importCertificate(caPem, id), Error::None);

        // A DELETE-mode reader permits BEGIN IMMEDIATE but blocks the exclusive commit.
        ReaderPin reader;
        QVERIFY(reader.pin(sandbox.databasePath()));
        QCOMPARE(catalog.importCertificate(clientPem, id), Error::StorageUnavailable);
        reader.release();
        QCOMPARE(id, caId);
        QVERIFY(QFileInfo::exists(sandbox.certificatePath(clientId)));
        QByteArray der;
        QCOMPARE(catalog.get(clientId, der), Error::NotFound);
        QCOMPARE(catalog.importCertificate(clientPem, id), Error::None);
        QCOMPARE(id, clientId);

        QVERIFY(reader.pin(sandbox.databasePath()));
        QCOMPARE(catalog.remove(clientId), Error::StorageUnavailable);
        reader.release();
        QCOMPARE(catalog.get(clientId, der), Error::None);
        QCOMPARE(der, clientDer);
        QCOMPARE(catalog.remove(clientId), Error::None);
    }

    void revokesBindingBeforePublishingUnindexedRow()
    {
        Sandbox sandbox(QStringLiteral("binding-publish"));
        QVERIFY(sandbox.prepare());
        MachineCatalog catalog(sandbox.metadataDirectory(), sandbox.certificatesDirectory());
        const auto binding = bindingPath(sandbox, caId);
        QVERIFY(writeBinding(binding, bindingContent(caId), QFileDevice::ReadOwner | QFileDevice::WriteOwner
            | QFileDevice::ReadGroup));
        QVERIFY(QFileInfo(binding).isFile());

        QByteArray id;
        Error error = catalog.importCertificate(caPem, id);
        QCOMPARE(error, Error::None);
        QCOMPARE(id, caId);
        QVERIFY(!QFileInfo(binding).exists());
        QCOMPARE(entryNames(sandbox.metadataDirectory()), QStringList{QStringLiteral("catalog.sqlite3")});

        // An already indexed duplicate import leaves the binding untouched.
        QVERIFY(writeBinding(binding, bindingContent(caId), QFileDevice::ReadOwner | QFileDevice::WriteOwner
            | QFileDevice::ReadGroup));
        QByteArray duplicate;
        error = catalog.importCertificate(caDer, duplicate);
        QCOMPARE(error, Error::None);
        QCOMPARE(duplicate, caId);
        QVERIFY(QFileInfo(binding).exists());

        // A second unindexed row revokes its own binding, and the absent
        // identifier simply stays absent (the metadata directory is still
        // synced for identifiers without a binding).
        const auto clientBinding = bindingPath(sandbox, clientId);
        QVERIFY(writeBinding(clientBinding, bindingContent(clientId), QFileDevice::ReadOwner | QFileDevice::WriteOwner
            | QFileDevice::ReadGroup));
        error = catalog.importCertificate(clientPem, id);
        QCOMPARE(error, Error::None);
        QCOMPARE(id, clientId);
        QVERIFY(!QFileInfo(clientBinding).exists());
        QVERIFY(QFileInfo(binding).exists());

        {
            MachineCatalog reopened(sandbox.metadataDirectory(), sandbox.certificatesDirectory());
            QList<QByteArray> ids;
            error = reopened.list(QByteArray(), 128, ids);
            QCOMPARE(error, Error::None);
            QCOMPARE(ids, sortedIds({caId, clientId}));
            const auto entries = entryNames(sandbox.metadataDirectory());
            QVERIFY(entries.contains(QStringLiteral("catalog.sqlite3")));
            QVERIFY(entries.contains(QFileInfo(binding).fileName()));
            QVERIFY(!entries.contains(QFileInfo(clientBinding).fileName()));
        }
    }

    void revokesBindingBeforeDeletingIndexedRow()
    {
        Sandbox sandbox(QStringLiteral("binding-delete"));
        QVERIFY(sandbox.prepare());
        MachineCatalog catalog(sandbox.metadataDirectory(), sandbox.certificatesDirectory());
        QByteArray id;
        Error error = catalog.importCertificate(caPem, id);
        QCOMPARE(error, Error::None);
        QCOMPARE(id, caId);

        const auto binding = bindingPath(sandbox, caId);
        QVERIFY(writeBinding(binding, bindingContent(caId), QFileDevice::ReadOwner | QFileDevice::WriteOwner
            | QFileDevice::ReadGroup));
        QVERIFY(QFileInfo(binding).exists());

        error = catalog.remove(caId);
        QCOMPARE(error, Error::None);
        QVERIFY(!QFileInfo(binding).exists());
        QList<QByteArray> ids;
        error = catalog.list(QByteArray(), 128, ids);
        QCOMPARE(error, Error::None);
        QVERIFY(ids.isEmpty());

        error = catalog.remove(caId);
        QCOMPARE(error, Error::NotFound);
        QVERIFY(!QFileInfo(binding).exists());
        QCOMPARE(entryNames(sandbox.metadataDirectory()), QStringList{QStringLiteral("catalog.sqlite3")});

        {
            MachineCatalog reopened(sandbox.metadataDirectory(), sandbox.certificatesDirectory());
            error = reopened.list(QByteArray(), 128, ids);
            QCOMPARE(error, Error::None);
            QVERIFY(ids.isEmpty());
            QVERIFY(!QFileInfo(binding).exists());
            QCOMPARE(reopened.remove(caId), Error::NotFound);
        }
    }

    void revokesBindingWhenReusingOrphan()
    {
        Sandbox sandbox(QStringLiteral("binding-orphan"));
        QVERIFY(sandbox.prepare());
        QFile orphan(sandbox.certificatePath(clientId));
        QVERIFY(orphan.open(QIODevice::WriteOnly | QIODevice::Truncate));
        QCOMPARE(orphan.write(clientDer), static_cast<qint64>(clientDer.size()));
        orphan.close();

        const auto binding = bindingPath(sandbox, clientId);
        QVERIFY(writeBinding(binding, bindingContent(clientId), QFileDevice::ReadOwner | QFileDevice::WriteOwner
            | QFileDevice::ReadGroup));
        QVERIFY(QFileInfo(binding).exists());

        MachineCatalog catalog(sandbox.metadataDirectory(), sandbox.certificatesDirectory());
        QByteArray id;
        Error error = catalog.importCertificate(clientPem, id);
        QCOMPARE(error, Error::None);
        QCOMPARE(id, clientId);
        QVERIFY(!QFileInfo(binding).exists());
        QList<QByteArray> ids;
        error = catalog.list(QByteArray(), 128, ids);
        QCOMPARE(error, Error::None);
        QCOMPARE(ids, (QList<QByteArray>{clientId}));

        {
            MachineCatalog reopened(sandbox.metadataDirectory(), sandbox.certificatesDirectory());
            error = reopened.list(QByteArray(), 128, ids);
            QCOMPARE(error, Error::None);
            QCOMPARE(ids, (QList<QByteArray>{clientId}));
            QVERIFY(!QFileInfo(binding).exists());
            QCOMPARE(reopened.remove(clientId), Error::None);
            QVERIFY(!QFileInfo(sandbox.certificatePath(clientId)).exists());
        }
    }

    void refusesUnsafeBindingEntries()
    {
        const auto bindingPermissions = QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ReadGroup;
        const auto groupWritable = bindingPermissions | QFileDevice::WriteGroup;

        auto refusesImport = [this](Sandbox &sandbox, const QString &target, const QString &binding, auto &&createEntry, auto &&removeEntry) {
            QVERIFY(createEntry(target, binding));
            QVERIFY(QFileInfo(binding).exists());

            MachineCatalog catalog(sandbox.metadataDirectory(), sandbox.certificatesDirectory());
            QByteArray id;
            Error error = catalog.importCertificate(caPem, id);
            QCOMPARE(error, Error::Failed);
            QVERIFY(QFileInfo(binding).exists());
            QVERIFY(entryNames(sandbox.metadataDirectory()).contains(QFileInfo(binding).fileName()));
            QList<QByteArray> ids;
            error = catalog.list(QByteArray(), 128, ids);
            QCOMPARE(error, Error::None);
            QVERIFY(ids.isEmpty());

            QVERIFY(removeEntry(target, binding));
            error = catalog.importCertificate(caPem, id);
            QCOMPARE(error, Error::None);
            QCOMPARE(id, caId);
        };

        auto refusesRemove = [this](Sandbox &sandbox, const QString &target, const QString &binding, auto &&createEntry, auto &&removeEntry) {
            QVERIFY(createEntry(target, binding));
            QVERIFY(QFileInfo(binding).exists());

            MachineCatalog catalog(sandbox.metadataDirectory(), sandbox.certificatesDirectory());
            Error error = catalog.remove(caId);
            QCOMPARE(error, Error::Failed);
            QVERIFY(QFileInfo(binding).exists());
            QVERIFY(entryNames(sandbox.metadataDirectory()).contains(QFileInfo(binding).fileName()));
            QList<QByteArray> ids;
            error = catalog.list(QByteArray(), 128, ids);
            QCOMPARE(error, Error::None);
            QCOMPARE(ids, (QList<QByteArray>{caId}));

            QVERIFY(removeEntry(target, binding));
            error = catalog.remove(caId);
            QCOMPARE(error, Error::None);
            QVERIFY(!QFileInfo(binding).exists());
            error = catalog.list(QByteArray(), 128, ids);
            QCOMPARE(error, Error::None);
            QVERIFY(ids.isEmpty());
        };

        auto symlinkEntry = [](const QString &target, const QString &path) {
            return createSymlink(target, path) && QFileInfo(path).isSymLink();
        };
        auto symlinkRemoval = [](const QString &, const QString &path) { return QFile::remove(path); };

        auto directoryEntry = [](const QString &, const QString &path) { return QDir().mkdir(path) && QFileInfo(path).isDir(); };
        auto directoryRemoval = [](const QString &, const QString &path) { return QDir().rmdir(path); };

        auto hardlinkEntry = [this, bindingPermissions](const QString &, const QString &path) {
            if (!writeBinding(path, bindingContent(caId), bindingPermissions))
                return false;
            return makeHardLink(path, path + QStringLiteral(".link"));
        };
        auto hardlinkRemoval = [](const QString &, const QString &path) {
            return QFile::remove(path) && QFile::remove(path + QStringLiteral(".link"));
        };

        auto groupWritableEntry = [this, groupWritable](const QString &, const QString &path) {
            return writeBinding(path, bindingContent(caId), groupWritable) && QFileInfo(path).isFile();
        };
        auto groupWritableRemoval = [](const QString &, const QString &path) { return QFile::remove(path); };

        {
            Sandbox sandbox(QStringLiteral("binding-symlink"));
            QVERIFY(sandbox.prepare());
            const auto target = sandbox.metadataDirectory();
            const auto binding = bindingPath(sandbox, caId);
            refusesImport(sandbox, target, binding, symlinkEntry, symlinkRemoval);
            refusesRemove(sandbox, target, binding, symlinkEntry, symlinkRemoval);
            {
                MachineCatalog reopened(sandbox.metadataDirectory(), sandbox.certificatesDirectory());
                QList<QByteArray> ids;
                Error error = reopened.list(QByteArray(), 128, ids);
                QCOMPARE(error, Error::None);
                QVERIFY(ids.isEmpty());
                QVERIFY(!QFileInfo(binding).exists());
            }
        }

        {
            Sandbox sandbox(QStringLiteral("binding-directory"));
            QVERIFY(sandbox.prepare());
            const auto binding = bindingPath(sandbox, caId);
            refusesImport(sandbox, binding, binding, directoryEntry, directoryRemoval);
            refusesRemove(sandbox, binding, binding, directoryEntry, directoryRemoval);
        }

        {
            Sandbox sandbox(QStringLiteral("binding-hardlink"));
            QVERIFY(sandbox.prepare());
            const auto binding = bindingPath(sandbox, caId);
            refusesImport(sandbox, binding, binding, hardlinkEntry, hardlinkRemoval);
            refusesRemove(sandbox, binding, binding, hardlinkEntry, hardlinkRemoval);
        }

        {
            Sandbox sandbox(QStringLiteral("binding-group-writable"));
            QVERIFY(sandbox.prepare());
            const auto binding = bindingPath(sandbox, caId);
            refusesImport(sandbox, binding, binding, groupWritableEntry, groupWritableRemoval);
            refusesRemove(sandbox, binding, binding, groupWritableEntry, groupWritableRemoval);
        }
    }

    void keepsIndexedDuplicateImportAndBindingUnchanged()
    {
        Sandbox sandbox(QStringLiteral("binding-duplicate"));
        QVERIFY(sandbox.prepare());
        MachineCatalog catalog(sandbox.metadataDirectory(), sandbox.certificatesDirectory());
        QByteArray id;
        Error error = catalog.importCertificate(caPem, id);
        QCOMPARE(error, Error::None);
        QCOMPARE(id, caId);

        const auto binding = bindingPath(sandbox, caId);
        QVERIFY(writeBinding(binding, bindingContent(caId), QFileDevice::ReadOwner | QFileDevice::WriteOwner
            | QFileDevice::ReadGroup));
        QVERIFY(QFileInfo(binding).exists());

        // An already indexed duplicate import does not touch the binding.
        QByteArray duplicate;
        error = catalog.importCertificate(caDer, duplicate);
        QCOMPARE(error, Error::None);
        QCOMPARE(duplicate, caId);
        QVERIFY(QFileInfo(binding).exists());
        QList<QByteArray> ids;
        error = catalog.list(QByteArray(), 128, ids);
        QCOMPARE(error, Error::None);
        QCOMPARE(ids, (QList<QByteArray>{caId}));

        {
            MachineCatalog reopened(sandbox.metadataDirectory(), sandbox.certificatesDirectory());
            error = reopened.list(QByteArray(), 128, ids);
            QCOMPARE(error, Error::None);
            QCOMPARE(ids, (QList<QByteArray>{caId}));
            QVERIFY(QFileInfo(binding).exists());
        }
    }

#ifdef SFERA_CATALOG_COMPAT
    void compatCppWritesRustReadsV1RoundTrip()
    {
        runCompatV1RoundTrip<CppMachineCatalog, RustMachineCatalog>(QStringLiteral("compat-cpp-rust"));
    }

    void compatRustWritesCppReadsV1RoundTrip()
    {
        runCompatV1RoundTrip<RustMachineCatalog, CppMachineCatalog>(QStringLiteral("compat-rust-cpp"));
    }

private:
    template<class First, class Second>
    void runCompatV1RoundTrip(const QString &tag)
    {
        Sandbox sandbox(tag);
        QVERIFY(sandbox.prepare());
        QByteArray id;
        {
            First writer(sandbox.metadataDirectory(), sandbox.certificatesDirectory());
            QCOMPARE(writer.importCertificate(caPem, id), Error::None);
            QCOMPARE(id, caId);
        }
        QCOMPARE(userVersion(sandbox.databasePath()), 1);
        QByteArray sql;
        QVERIFY(queryValue(sandbox.databasePath(), "SELECT sql FROM sqlite_master", sql));
        QCOMPARE(sql, expectedV1SchemaSql());
        Error error = Error::None;
        {
            Second other(sandbox.metadataDirectory(), sandbox.certificatesDirectory());
            QCOMPARE(listPage(other, {}, 128, error), (QList<QByteArray>{caId}));
            QCOMPARE(error, Error::None);
            QCOMPARE(fetch(other, caId, error), caDer);
            QCOMPARE(error, Error::None);
            QByteArray duplicateId;
            QCOMPARE(other.importCertificate(caDer, duplicateId), Error::None);
            QCOMPARE(duplicateId, caId);
            QCOMPARE(other.importCertificate(clientDer, id), Error::None);
            QCOMPARE(id, clientId);
            QCOMPARE(other.remove(caId), Error::None);
        }
        First reopened(sandbox.metadataDirectory(), sandbox.certificatesDirectory());
        QCOMPARE(listPage(reopened, {}, 128, error), (QList<QByteArray>{clientId}));
        QCOMPARE(error, Error::None);
        QCOMPARE(fetch(reopened, clientId, error), clientDer);
        QCOMPARE(error, Error::None);
        QCOMPARE(reopened.remove(caId), Error::NotFound);
        QVERIFY(!QFileInfo::exists(sandbox.certificatePath(caId)));
        QCOMPARE(reopened.remove(clientId), Error::None);
    }
#endif

private:
    QByteArray caPem, clientPem, nonSigningCaPem;
    QByteArray caDer, clientDer, nonSigningCaDer;
    QByteArray caId, clientId, nonSigningCaId;
};

QTEST_GUILESS_MAIN(MachineCatalogTest)
#include "machine_catalog_test.moc"
