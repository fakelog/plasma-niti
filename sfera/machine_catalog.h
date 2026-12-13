#pragma once

#include <QByteArray>
#include <QByteArrayView>
#include <QList>
#include <QString>
#include <QtGlobal>

class CppMachineCatalog {
public:
    enum class Error {
        None,
        InvalidInput,
        InvalidCertificate,
        NotFound,
        StorageUnavailable,
        Failed,
    };

    CppMachineCatalog(QString metadataDirectory, QString certificatesDirectory);

    Error importCertificate(QByteArrayView input, QByteArray &id) const;
    Error list(QByteArrayView after, quint32 limit, QList<QByteArray> &ids) const;
    Error get(QByteArrayView id, QByteArray &der) const;
    Error remove(QByteArrayView id) const;

private:
    QString m_metadataDirectory;
    QString m_certificatesDirectory;
};

class RustMachineCatalog {
public:
    using Error = CppMachineCatalog::Error;

    RustMachineCatalog(QString metadataDirectory, QString certificatesDirectory);

    Error importCertificate(QByteArrayView input, QByteArray &id) const;
    Error list(QByteArrayView after, quint32 limit, QList<QByteArray> &ids) const;
    Error get(QByteArrayView id, QByteArray &der) const;
    Error remove(QByteArrayView id) const;

private:
    QString m_metadataDirectory;
    QString m_certificatesDirectory;
};

#ifdef SFERA_RUST_CATALOG
using MachineCatalog = RustMachineCatalog;
#else
using MachineCatalog = CppMachineCatalog;
#endif
