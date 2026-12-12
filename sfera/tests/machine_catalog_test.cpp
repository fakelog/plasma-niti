#include "machine_catalog.h"

#include <QCryptographicHash>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QList>
#include <QScopeGuard>
#include <QStringList>
#include <QTemporaryDir>
#include <QTest>
#include <sqlite3.h>

#include <unistd.h>

#include <algorithm>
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

QList<QByteArray> sortedIds(std::initializer_list<QByteArray> ids)
{
    QList<QByteArray> sorted(ids);
    std::sort(sorted.begin(), sorted.end());
    return sorted;
}

QList<QByteArray> listPage(const MachineCatalog &catalog, QByteArrayView after, quint32 limit,
                           Error &error)
{
    QList<QByteArray> ids;
    error = catalog.list(after, limit, ids);
    return ids;
}

QByteArray fetch(const MachineCatalog &catalog, QByteArrayView id, Error &error)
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

        QVERIFY(QFileInfo(sandbox.databasePath()).isFile());
        QCOMPARE(userVersion(sandbox.databasePath()), 1);
        QCOMPARE(QDir(sandbox.certificatesDirectory())
                     .entryList(QDir::Files | QDir::Hidden | QDir::System),
                 QStringList{QString::fromLatin1(caId.mid(7)) + QStringLiteral(".der")});
        QFile stored(sandbox.certificatePath(caId));
        QVERIFY(stored.open(QIODevice::ReadOnly));
        QCOMPARE(stored.readAll(), caDer);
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
        const QList<QByteArray> invalid{
            caPem + clientPem,
            privateKey,
            caDer + clientDer,
            caDer + '\0',
            caDer.chopped(1),
            QByteArrayLiteral("-----BEGIN CERTIFICATE-----END CERTIFICATE-----"),
        };
        for (const auto &input : invalid) {
            QByteArray rejected;
            error = catalog.importCertificate(input, rejected);
            QVERIFY2(error == Error::InvalidCertificate, errorName(error));
        }

        QCOMPARE(listPage(catalog, QByteArray(), 128, error), (QList<QByteArray>{caId}));
        QVERIFY2(error == Error::None, errorName(error));
        QCOMPARE(fetch(catalog, caId, error), caDer);
        QVERIFY2(error == Error::None, errorName(error));
        QCOMPARE(QDir(sandbox.certificatesDirectory()).entryList(QDir::Files | QDir::Hidden),
                 QStringList{QString::fromLatin1(caId.mid(7)) + QStringLiteral(".der")});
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

private:
    QByteArray caPem, clientPem, nonSigningCaPem;
    QByteArray caDer, clientDer, nonSigningCaDer;
    QByteArray caId, clientId, nonSigningCaId;
};

QTEST_GUILESS_MAIN(MachineCatalogTest)
#include "machine_catalog_test.moc"
