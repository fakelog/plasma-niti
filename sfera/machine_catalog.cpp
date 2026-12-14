#include "machine_catalog.h"

#include "certificate.h"

#include <QDir>
#include <QFile>

#include <sqlite3.h>

#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

#include <atomic>
#include <cerrno>
#include <cstring>
#include <utility>

namespace {
using Error = MachineCatalog::Error;

constexpr qsizetype maxInputSize = 16 * 1024 * 1024;
constexpr quint32 maxPageSize = 128;
constexpr int catalogVersion = 1;
constexpr auto catalogFileName = "catalog.sqlite3";
constexpr qsizetype idSize = 71;
constexpr qsizetype idPrefixSize = 7;
constexpr qsizetype derNameSize = idSize - idPrefixSize;
constexpr auto catalogTableName = "certificates";
constexpr auto canonicalSchemaSql = "CREATE TABLE certificates ("
                                    "id TEXT PRIMARY KEY NOT NULL"
                                    " CHECK (length(id) = 71"
                                    " AND substr(id, 1, 7) = 'sha256:'"
                                    " AND substr(id, 8) NOT GLOB '*[^0-9a-f]*')"
                                    ") WITHOUT ROWID";

bool isValidId(QByteArrayView id)
{
    if (id.size() != idSize || std::memcmp(id.data(), "sha256:", idPrefixSize) != 0)
        return false;
    for (qsizetype index = idPrefixSize; index < idSize; ++index) {
        const char character = id[index];
        if (!((character >= '0' && character <= '9') || (character >= 'a' && character <= 'f')))
            return false;
    }
    return true;
}

QByteArray leafName(QByteArrayView id)
{
    return QByteArray(id.data() + idPrefixSize, derNameSize) + QByteArrayLiteral(".der");
}

// Sync even on ENOENT: an earlier unlink may have failed its directory sync.
Error revokeBinding(int metadataFd, QByteArrayView id)
{
    const QByteArray name = QByteArray(id.data() + idPrefixSize, derNameSize) + QByteArrayLiteral(".binding");
    struct stat info {};
    if (::fstatat(metadataFd, name.constData(), &info, AT_SYMLINK_NOFOLLOW) != 0) {
        if (errno != ENOENT)
            return Error::Failed;
        return ::fsync(metadataFd) == 0 ? Error::None : Error::StorageUnavailable;
    }
    if (!S_ISREG(info.st_mode) || info.st_nlink != 1 || (info.st_uid != 0 && info.st_uid != ::geteuid())
        || (info.st_mode & (S_IWGRP | S_IWOTH)) != 0) {
        return Error::Failed;
    }
    if (::unlinkat(metadataFd, name.constData(), 0) != 0 && errno != ENOENT)
        return Error::Failed;
    return ::fsync(metadataFd) == 0 ? Error::None : Error::StorageUnavailable;
}

// The provisioned directory must be a real directory owned by this process
// with no group or world access; the descriptor pins the identity used for
// every later openat().
struct DirectoryHandle {
    DirectoryHandle() = default;
    DirectoryHandle(const DirectoryHandle &) = delete;
    DirectoryHandle &operator=(const DirectoryHandle &) = delete;
    ~DirectoryHandle()
    {
        if (fd >= 0)
            ::close(fd);
    }

    bool open(const QString &directory)
    {
        if (directory.isEmpty() || !QDir::isAbsolutePath(directory))
            return false;
        const auto encoded = QFile::encodeName(directory);
        if (encoded.isEmpty() || encoded.contains('\0'))
            return false;
        const int opened = ::open(encoded.constData(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
        if (opened < 0)
            return false;
        struct stat info {};
        if (::fstat(opened, &info) != 0 || !S_ISDIR(info.st_mode) || info.st_uid != ::geteuid()
            || (info.st_mode & (S_IRWXG | S_IRWXO)) != 0) {
            ::close(opened);
            return false;
        }
        fd = opened;
        path = encoded;
        status = info;
        return true;
    }

    int fd = -1;
    QByteArray path;
    struct stat status {};
};

// One exclusive lock covers the index and the certificate files of a catalog,
// including the cleanup that follows a durable index change. It is taken on
// the index file itself, so no extra name appears in the provisioned
// directories; flock() is independent of the POSIX locks SQLite uses there.
struct CatalogLock {
    CatalogLock() = default;
    CatalogLock(const CatalogLock &) = delete;
    CatalogLock &operator=(const CatalogLock &) = delete;
    ~CatalogLock()
    {
        if (fd >= 0)
            ::close(fd);
    }

    bool acquire(int directoryFd)
    {
        // The provisioned directory already keeps the index and its sidecars
        // private; this only pins a regular owner file and never follows a
        // link that could point outside that namespace.
        const int opened = ::openat(directoryFd, catalogFileName,
                                    O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
        if (opened < 0)
            return false;
        struct stat info {};
        if (::fstat(opened, &info) != 0 || !S_ISREG(info.st_mode) || info.st_uid != ::geteuid()) {
            ::close(opened);
            return false;
        }
        while (::flock(opened, LOCK_EX) != 0) {
            if (errno == EINTR)
                continue;
            ::close(opened);
            return false;
        }
        fd = opened;
        return true;
    }

    int fd = -1;
};

struct Statement {
    Statement() = default;
    Statement(const Statement &) = delete;
    Statement &operator=(const Statement &) = delete;
    ~Statement()
    {
        if (handle)
            sqlite3_finalize(handle);
    }

    sqlite3_stmt *handle = nullptr;
};

struct Database {
    Database() = default;
    Database(const Database &) = delete;
    Database &operator=(const Database &) = delete;
    ~Database()
    {
        if (handle)
            sqlite3_close(handle);
    }

    sqlite3 *handle = nullptr;
};

enum class LeafRead { Ok, Missing, Failed };

Error mapSqlite(int code)
{
    switch (code) {
    case SQLITE_OK:
    case SQLITE_ROW:
    case SQLITE_DONE:
        return Error::None;
    case SQLITE_CANTOPEN:
    case SQLITE_NOTADB:
    case SQLITE_CORRUPT:
    case SQLITE_PERM:
    case SQLITE_AUTH:
    case SQLITE_BUSY:
    case SQLITE_LOCKED:
    case SQLITE_READONLY:
    case SQLITE_FULL:
        return Error::StorageUnavailable;
    default:
        break;
    }
    return (code & 0xff) == SQLITE_IOERR ? Error::StorageUnavailable : Error::Failed;
}

Error prepare(sqlite3 *database, const char *text, Statement &statement)
{
    return mapSqlite(sqlite3_prepare_v2(database, text, -1, &statement.handle, nullptr));
}

Error execute(sqlite3 *database, const char *text)
{
    return mapSqlite(sqlite3_exec(database, text, nullptr, nullptr, nullptr));
}

Error readUserVersion(sqlite3 *database, int &version)
{
    Statement statement;
    if (const auto error = prepare(database, "PRAGMA user_version", statement); error != Error::None)
        return error;
    const int step = sqlite3_step(statement.handle);
    if (step != SQLITE_ROW)
        return mapSqlite(step);
    version = sqlite3_column_int(statement.handle, 0);
    return Error::None;
}

// Version 1 is exactly one table with the declared definition, including its
// binary collation, so a foreign or drifted schema is never used for listing.
Error verifySchema(sqlite3 *database)
{
    Statement statement;
    if (const auto error = prepare(database, "SELECT type, name, sql FROM sqlite_master", statement);
        error != Error::None)
        return error;
    if (sqlite3_step(statement.handle) != SQLITE_ROW)
        return Error::StorageUnavailable;
    const auto matches = [&](int column, QByteArrayView expected) {
        const auto *text = reinterpret_cast<const char *>(sqlite3_column_text(statement.handle, column));
        return text && QByteArrayView(text, sqlite3_column_bytes(statement.handle, column)) == expected;
    };
    if (!matches(0, "table") || !matches(1, catalogTableName) || !matches(2, canonicalSchemaSql))
        return Error::StorageUnavailable;
    return sqlite3_step(statement.handle) == SQLITE_DONE ? Error::None : Error::StorageUnavailable;
}

// An unversioned database is adopted only when it is completely empty; any
// pre-existing object means the file was not created by this catalog.
Error verifyEmptyDatabase(sqlite3 *database)
{
    Statement statement;
    if (const auto error = prepare(database, "SELECT count(*) FROM sqlite_master", statement);
        error != Error::None)
        return error;
    if (sqlite3_step(statement.handle) != SQLITE_ROW)
        return Error::StorageUnavailable;
    return sqlite3_column_int64(statement.handle, 0) == 0 ? Error::None : Error::StorageUnavailable;
}

Error createSchema(sqlite3 *database)
{
    if (const auto error = execute(database, "BEGIN IMMEDIATE"); error != Error::None)
        return error;
    auto error = execute(database, canonicalSchemaSql);
    if (error == Error::None)
        error = execute(database, "PRAGMA user_version = 1");
    if (error == Error::None)
        error = execute(database, "COMMIT");
    if (error == Error::None)
        return verifySchema(database);
    execute(database, "ROLLBACK");
    return error;
}

// Commit durability of the index, including removal of the DELETE journal and
// the directory sync that unlinks it, needs EXTRA rather than FULL.
Error enforceDurabilityPragmas(sqlite3 *database)
{
    {
        Statement statement;
        if (const auto error = prepare(database, "PRAGMA synchronous = EXTRA", statement);
            error != Error::None)
            return error;
        const int step = sqlite3_step(statement.handle);
        if (step != SQLITE_ROW && step != SQLITE_DONE)
            return mapSqlite(step);
    }
    {
        Statement statement;
        if (const auto error = prepare(database, "PRAGMA journal_mode = DELETE", statement); error != Error::None)
            return error;
        if (sqlite3_step(statement.handle) != SQLITE_ROW)
            return Error::StorageUnavailable;
    }
    // The values in force are what decide durability, so both are read back.
    Statement synchronous;
    if (const auto error = prepare(database, "PRAGMA synchronous", synchronous); error != Error::None)
        return error;
    if (sqlite3_step(synchronous.handle) != SQLITE_ROW || sqlite3_column_int(synchronous.handle, 0) != 3)
        return Error::StorageUnavailable;
    Statement journal;
    if (const auto error = prepare(database, "PRAGMA journal_mode", journal); error != Error::None)
        return error;
    if (sqlite3_step(journal.handle) != SQLITE_ROW)
        return Error::StorageUnavailable;
    const auto *mode = reinterpret_cast<const char *>(sqlite3_column_text(journal.handle, 0));
    const auto size = sqlite3_column_bytes(journal.handle, 0);
    return mode && QByteArrayView(mode, size) == QByteArrayView("delete") ? Error::None
                                                                          : Error::StorageUnavailable;
}

Error openCatalog(const QByteArray &databasePath, Database &database)
{
    const int opened = sqlite3_open_v2(databasePath.constData(), &database.handle,
                                       SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_NOMUTEX, nullptr);
    if (opened != SQLITE_OK)
        return mapSqlite(opened);

    int version = 0;
    if (const auto error = readUserVersion(database.handle, version); error != Error::None)
        return error;
    // Persistent settings are only changed on a database already proven to be
    // ours; a foreign or unrecognized one is left untouched.
    if (version == catalogVersion) {
        if (const auto error = verifySchema(database.handle); error != Error::None)
            return error;
        return enforceDurabilityPragmas(database.handle);
    }
    if (version != 0)
        return Error::StorageUnavailable;
    if (const auto error = verifyEmptyDatabase(database.handle); error != Error::None)
        return error;
    if (const auto error = enforceDurabilityPragmas(database.handle); error != Error::None)
        return error;
    return createSchema(database.handle);
}

struct OpenedCatalog {
    OpenedCatalog() = default;
    OpenedCatalog(const OpenedCatalog &) = delete;
    OpenedCatalog &operator=(const OpenedCatalog &) = delete;

    DirectoryHandle metadata;
    DirectoryHandle certificates;
    CatalogLock lock;
    Database database;
};

Error openForOperation(const QString &metadataDirectory, const QString &certificatesDirectory, OpenedCatalog &catalog)
{
    if (!catalog.metadata.open(metadataDirectory) || !catalog.certificates.open(certificatesDirectory))
        return Error::StorageUnavailable;
    if (catalog.metadata.status.st_dev == catalog.certificates.status.st_dev
        && catalog.metadata.status.st_ino == catalog.certificates.status.st_ino)
        return Error::StorageUnavailable;
    if (!catalog.lock.acquire(catalog.metadata.fd))
        return Error::StorageUnavailable;
    // Index and leaf state are only read after the lock is held.
    const auto databasePath = catalog.metadata.path + QByteArrayLiteral("/") + catalogFileName;
    return openCatalog(databasePath, catalog.database);
}

LeafRead readLeaf(int directoryFd, const QByteArray &name, QByteArray &contents, struct stat *status = nullptr,
                  bool syncInode = false)
{
    contents.clear();
    const int opened = ::openat(directoryFd, name.constData(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (opened < 0)
        return errno == ENOENT ? LeafRead::Missing : LeafRead::Failed;
    struct stat info {};
    if (::fstat(opened, &info) != 0 || !S_ISREG(info.st_mode)) {
        ::close(opened);
        return LeafRead::Failed;
    }
    QByteArray data;
    char buffer[16384];
    auto result = LeafRead::Ok;
    for (;;) {
        const auto count = ::read(opened, buffer, sizeof buffer);
        if (count < 0) {
            if (errno == EINTR)
                continue;
            result = LeafRead::Failed;
            break;
        }
        if (count == 0)
            break;
        if (data.size() + count > maxInputSize) {
            result = LeafRead::Failed;
            break;
        }
        data.append(buffer, static_cast<qsizetype>(count));
    }
    if (result == LeafRead::Ok && data.size() != static_cast<qsizetype>(info.st_size))
        result = LeafRead::Failed;
    // Sync the inode actually read, so its bytes are on disk before the caller
    // lets the index reference them.
    if (result == LeafRead::Ok && syncInode && ::fsync(opened) != 0)
        result = LeafRead::Failed;
    ::close(opened);
    if (result != LeafRead::Ok)
        return result;
    if (status)
        *status = info;
    contents = std::move(data);
    return LeafRead::Ok;
}

// A leaf is only usable when its bytes are one DER X.509 whose digest is the
// requested identifier; a missing, unreadable or mismatched file is an
// integrity failure, never a short read.
LeafRead readMatchingLeaf(int directoryFd, const QByteArray &name, QByteArrayView id, QByteArray &contents,
                          struct stat *status = nullptr)
{
    const auto read = readLeaf(directoryFd, name, contents, status);
    if (read != LeafRead::Ok)
        return read;
    if (!SferaCertificate::decodeCertificate(contents))
        return LeafRead::Failed;
    return QByteArrayView(SferaCertificate::credentialId(contents)) == id ? LeafRead::Ok : LeafRead::Failed;
}

bool writeAll(int fd, QByteArrayView contents)
{
    const char *cursor = contents.data();
    qsizetype remaining = contents.size();
    while (remaining > 0) {
        const auto count = ::write(fd, cursor, static_cast<size_t>(remaining));
        if (count < 0) {
            if (errno == EINTR)
                continue;
            return false;
        }
        if (count == 0)
            return false;
        cursor += count;
        remaining -= count;
    }
    return true;
}

// The canonical name is published without replacing anything: link() fails
// when the name exists, so an unrelated or corrupt object is never overwritten.
bool publishLeaf(int directoryFd, const QByteArray &name, QByteArrayView contents)
{
    static std::atomic<unsigned> sequence {0};
    QByteArray temporary;
    int fd = -1;
    for (int attempt = 0; attempt < 8 && fd < 0; ++attempt) {
        temporary = QByteArrayLiteral(".catalog-")
            + QByteArray::number(static_cast<qulonglong>(::getpid())) + '-'
            + QByteArray::number(static_cast<qulonglong>(sequence.fetch_add(1))) + QByteArrayLiteral(".tmp");
        fd = ::openat(directoryFd, temporary.constData(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
        if (fd < 0 && errno != EEXIST)
            return false;
    }
    if (fd < 0)
        return false;
    bool written = writeAll(fd, contents) && ::fsync(fd) == 0;
    if (::close(fd) != 0)
        written = false;
    if (!written) {
        ::unlinkat(directoryFd, temporary.constData(), 0);
        return false;
    }
    if (::linkat(directoryFd, temporary.constData(), directoryFd, name.constData(), 0) != 0) {
        ::unlinkat(directoryFd, temporary.constData(), 0);
        return false;
    }
    ::unlinkat(directoryFd, temporary.constData(), 0);
    return ::fsync(directoryFd) == 0;
}

Error recordExists(sqlite3 *database, QByteArrayView id, bool &exists)
{
    Statement statement;
    if (const auto error = prepare(database, "SELECT 1 FROM certificates WHERE id = ?1", statement);
        error != Error::None)
        return error;
    if (sqlite3_bind_text(statement.handle, 1, id.data(), static_cast<int>(id.size()), SQLITE_TRANSIENT) != SQLITE_OK)
        return Error::Failed;
    const int step = sqlite3_step(statement.handle);
    if (step == SQLITE_ROW) {
        exists = true;
        return Error::None;
    }
    if (step == SQLITE_DONE) {
        exists = false;
        return Error::None;
    }
    return mapSqlite(step);
}

Error insertRecord(sqlite3 *database, QByteArrayView id)
{
    if (const auto error = execute(database, "BEGIN IMMEDIATE"); error != Error::None)
        return error;
    auto error = [&]() -> Error {
        Statement statement;
        if (const auto prepared = prepare(database, "INSERT INTO certificates (id) VALUES (?1)", statement);
            prepared != Error::None)
            return prepared;
        if (sqlite3_bind_text(statement.handle, 1, id.data(), static_cast<int>(id.size()), SQLITE_TRANSIENT)
            != SQLITE_OK)
            return Error::Failed;
        const int step = sqlite3_step(statement.handle);
        return step == SQLITE_DONE ? Error::None : mapSqlite(step);
    }();
    if (error == Error::None)
        error = execute(database, "COMMIT");
    if (error == Error::None)
        return Error::None;
    execute(database, "ROLLBACK");
    return error;
}

Error deleteRecord(sqlite3 *database, QByteArrayView id)
{
    if (const auto error = execute(database, "BEGIN IMMEDIATE"); error != Error::None)
        return error;
    auto error = [&]() -> Error {
        Statement statement;
        if (const auto prepared = prepare(database, "DELETE FROM certificates WHERE id = ?1", statement);
            prepared != Error::None)
            return prepared;
        if (sqlite3_bind_text(statement.handle, 1, id.data(), static_cast<int>(id.size()), SQLITE_TRANSIENT)
            != SQLITE_OK)
            return Error::Failed;
        const int step = sqlite3_step(statement.handle);
        if (step != SQLITE_DONE)
            return mapSqlite(step);
        return sqlite3_changes(database) == 1 ? Error::None : Error::Failed;
    }();
    if (error == Error::None)
        error = execute(database, "COMMIT");
    if (error == Error::None)
        return Error::None;
    execute(database, "ROLLBACK");
    return error;
}
}

CppMachineCatalog::CppMachineCatalog(QString metadataDirectory, QString certificatesDirectory)
    : m_metadataDirectory(std::move(metadataDirectory))
    , m_certificatesDirectory(std::move(certificatesDirectory))
{
}

CppMachineCatalog::Error CppMachineCatalog::importCertificate(QByteArrayView input, QByteArray &id) const
{
    if (input.size() > maxInputSize)
        return Error::InvalidInput;
    // The parser enforces one canonical public X.509 within the input bound.
    const auto certificate = SferaCertificate::parsePublicCertificate(input);
    if (!certificate)
        return Error::InvalidCertificate;

    OpenedCatalog catalog;
    if (const auto error = openForOperation(m_metadataDirectory, m_certificatesDirectory, catalog);
        error != Error::None)
        return error;

    const auto name = leafName(certificate->id);
    QByteArray stored;
    bool indexed = false;
    if (const auto error = recordExists(catalog.database.handle, certificate->id, indexed); error != Error::None)
        return error;
    if (indexed) {
        // An indexed record keeps its bytes: a differing or unreadable leaf is
        // an integrity failure, not a replacement opportunity.
        if (readLeaf(catalog.certificates.fd, name, stored) != LeafRead::Ok || stored != certificate->der)
            return Error::Failed;
        id = certificate->id;
        return Error::None;
    }

    // Reuse of an orphan owes the same durability as a publish: the crash that
    // left it may have persisted only the name, so this descriptor and the
    // directory are synced before a row can reference it.
    const auto leaf = readLeaf(catalog.certificates.fd, name, stored, nullptr, true);
    if (leaf == LeafRead::Failed)
        return Error::Failed;
    if (leaf == LeafRead::Ok) {
        // An unindexed leaf is reusable only if it is already this exact DER;
        // a different object under the canonical name is left untouched.
        if (stored != certificate->der || ::fsync(catalog.certificates.fd) != 0)
            return Error::Failed;
    } else if (!publishLeaf(catalog.certificates.fd, name, certificate->der)) {
        return Error::Failed;
    }

    // The DER is durable before the index can reference it, so an interrupted
    // import leaves an invisible leaf that the next import reuses.
    if (const auto error = revokeBinding(catalog.metadata.fd, certificate->id); error != Error::None)
        return error;
    if (const auto error = insertRecord(catalog.database.handle, certificate->id); error != Error::None)
        return error;
    id = certificate->id;
    return Error::None;
}

CppMachineCatalog::Error CppMachineCatalog::list(QByteArrayView after, quint32 limit, QList<QByteArray> &ids) const
{
    if (limit == 0 || limit > maxPageSize)
        return Error::InvalidInput;
    if (!after.isEmpty() && !isValidId(after))
        return Error::InvalidInput;

    OpenedCatalog catalog;
    if (const auto error = openForOperation(m_metadataDirectory, m_certificatesDirectory, catalog);
        error != Error::None)
        return error;

    Statement statement;
    if (const auto error = prepare(
            catalog.database.handle,
            "SELECT id FROM certificates WHERE id > ?1 ORDER BY id ASC LIMIT ?2", statement);
        error != Error::None)
        return error;
    const char *boundary = after.isEmpty() ? "" : after.data();
    if (sqlite3_bind_text(statement.handle, 1, boundary, static_cast<int>(after.size()), SQLITE_TRANSIENT)
            != SQLITE_OK
        || sqlite3_bind_int64(statement.handle, 2, static_cast<sqlite3_int64>(limit)) != SQLITE_OK)
        return Error::Failed;

    QList<QByteArray> page;
    for (;;) {
        const int step = sqlite3_step(statement.handle);
        if (step == SQLITE_DONE)
            break;
        if (step != SQLITE_ROW)
            return mapSqlite(step);
        const auto *text = reinterpret_cast<const char *>(sqlite3_column_text(statement.handle, 0));
        const auto size = sqlite3_column_bytes(statement.handle, 0);
        if (!text || !isValidId(QByteArrayView(text, size)))
            return Error::Failed;
        page.append(QByteArray(text, size));
    }
    ids = std::move(page);
    return Error::None;
}

CppMachineCatalog::Error CppMachineCatalog::get(QByteArrayView id, QByteArray &der) const
{
    if (!isValidId(id))
        return Error::InvalidInput;

    OpenedCatalog catalog;
    if (const auto error = openForOperation(m_metadataDirectory, m_certificatesDirectory, catalog);
        error != Error::None)
        return error;

    bool indexed = false;
    if (const auto error = recordExists(catalog.database.handle, id, indexed); error != Error::None)
        return error;
    if (!indexed)
        return Error::NotFound;

    QByteArray contents;
    if (readMatchingLeaf(catalog.certificates.fd, leafName(id), id, contents) != LeafRead::Ok)
        return Error::Failed;
    der = std::move(contents);
    return Error::None;
}

CppMachineCatalog::Error CppMachineCatalog::remove(QByteArrayView id) const
{
    if (!isValidId(id))
        return Error::InvalidInput;

    OpenedCatalog catalog;
    if (const auto error = openForOperation(m_metadataDirectory, m_certificatesDirectory, catalog);
        error != Error::None)
        return error;

    bool indexed = false;
    if (const auto error = recordExists(catalog.database.handle, id, indexed); error != Error::None)
        return error;
    if (!indexed)
        return Error::NotFound;

    // Identity and content are resolved before the index changes: an indexed
    // record whose DER is missing, unreadable, unsafe or mismatched is an
    // integrity failure that leaves the index unchanged, and is not confused
    // with a cleanup failure after a successful delete.
    const auto name = leafName(id);
    QByteArray contents;
    struct stat leafStatus {};
    if (readMatchingLeaf(catalog.certificates.fd, name, id, contents, &leafStatus) != LeafRead::Ok)
        return Error::Failed;
    struct stat current {};
    if (::fstatat(catalog.certificates.fd, name.constData(), &current, AT_SYMLINK_NOFOLLOW) != 0
        || !S_ISREG(current.st_mode) || current.st_dev != leafStatus.st_dev
        || current.st_ino != leafStatus.st_ino)
        return Error::Failed;

    // A crash may leave an unbound certificate, never a reusable authorization.
    if (const auto error = revokeBinding(catalog.metadata.fd, id); error != Error::None)
        return error;
    if (const auto error = deleteRecord(catalog.database.handle, id); error != Error::None)
        return error;
    ::unlinkat(catalog.certificates.fd, name.constData(), 0);
    ::fsync(catalog.certificates.fd);
    return Error::None;
}
