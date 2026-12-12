#pragma once

#include <QByteArray>
#include <QByteArrayView>
#include <QList>
#include <QString>
#include <QtGlobal>

class MachineCatalog {
public:
    enum class Error {
        None,
        InvalidInput,
        InvalidCertificate,
        NotFound,
        StorageUnavailable,
        Failed,
    };

    MachineCatalog(QString metadataDirectory, QString certificatesDirectory);

    Error importCertificate(QByteArrayView input, QByteArray &id) const;
    Error list(QByteArrayView after, quint32 limit, QList<QByteArray> &ids) const;
    Error get(QByteArrayView id, QByteArray &der) const;
    Error remove(QByteArrayView id) const;

private:
    QString m_metadataDirectory;
    QString m_certificatesDirectory;
};
