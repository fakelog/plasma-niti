#include "machine_catalog.h"

#include "certificate.h"

#include <QFile>

#include <cstddef>
#include <cstdint>
#include <utility>

namespace {
using Error = RustMachineCatalog::Error;

struct Bytes {
    const char *data;
    std::size_t len;

    QByteArrayView view() const { return {data, static_cast<qsizetype>(len)}; }
};

Bytes bytes(QByteArrayView value)
{
    return {value.data(), static_cast<std::size_t>(value.size())};
}

struct Directories {
    Bytes metadata;
    Bytes certificates;
};

struct Paths {
    QByteArray metadata;
    QByteArray certificates;

    Paths(const QString &index, const QString &leaves)
        : metadata(QFile::encodeName(index))
        , certificates(QFile::encodeName(leaves))
    {
    }

    Directories views() const { return {bytes(metadata), bytes(certificates)}; }
};

Error result(std::int32_t code)
{
    switch (code) {
    case 0: return Error::None;
    case 1: return Error::InvalidInput;
    case 2: return Error::InvalidCertificate;
    case 3: return Error::NotFound;
    case 4: return Error::StorageUnavailable;
    default: return Error::Failed;
    }
}
}

extern "C" {
std::int32_t sfera_catalog_import(Directories, Bytes, Bytes) noexcept;
std::int32_t sfera_catalog_list(Directories, Bytes, std::uint32_t, void *) noexcept;
std::int32_t sfera_catalog_get(Directories, Bytes, void *) noexcept;
std::int32_t sfera_catalog_remove(Directories, Bytes) noexcept;

std::int32_t sfera_catalog_matches_der(Bytes der, Bytes id) noexcept
{
    try {
        return SferaCertificate::decodeCertificate(der.view())
            && QByteArrayView(SferaCertificate::credentialId(der.view())) == id.view();
    } catch (...) {
        return 0;
    }
}

std::int32_t sfera_catalog_append_id(void *page, Bytes id) noexcept
{
    try {
        static_cast<QList<QByteArray> *>(page)->append(id.view().toByteArray());
        return 1;
    } catch (...) {
        return 0;
    }
}

std::int32_t sfera_catalog_set_der(void *output, Bytes der) noexcept
{
    try {
        *static_cast<QByteArray *>(output) = der.view().toByteArray();
        return 1;
    } catch (...) {
        return 0;
    }
}
}

RustMachineCatalog::RustMachineCatalog(QString metadataDirectory, QString certificatesDirectory)
    : m_metadataDirectory(std::move(metadataDirectory))
    , m_certificatesDirectory(std::move(certificatesDirectory))
{
}

RustMachineCatalog::Error RustMachineCatalog::importCertificate(QByteArrayView input, QByteArray &id) const
{
    if (input.size() > 16 * 1024 * 1024)
        return Error::InvalidInput;
    auto certificate = SferaCertificate::parsePublicCertificate(input);
    if (!certificate)
        return Error::InvalidCertificate;

    const Paths paths(m_metadataDirectory, m_certificatesDirectory);
    const auto error = result(sfera_catalog_import(paths.views(), bytes(certificate->id), bytes(certificate->der)));
    if (error == Error::None)
        id = std::move(certificate->id);
    return error;
}

RustMachineCatalog::Error RustMachineCatalog::list(QByteArrayView after, quint32 limit, QList<QByteArray> &ids) const
{
    const Paths paths(m_metadataDirectory, m_certificatesDirectory);
    QList<QByteArray> page;
    const auto error = result(sfera_catalog_list(paths.views(), bytes(after), limit, &page));
    if (error == Error::None)
        ids = std::move(page);
    return error;
}

RustMachineCatalog::Error RustMachineCatalog::get(QByteArrayView id, QByteArray &der) const
{
    const Paths paths(m_metadataDirectory, m_certificatesDirectory);
    QByteArray output;
    const auto error = result(sfera_catalog_get(paths.views(), bytes(id), &output));
    if (error == Error::None)
        der = std::move(output);
    return error;
}

RustMachineCatalog::Error RustMachineCatalog::remove(QByteArrayView id) const
{
    const Paths paths(m_metadataDirectory, m_certificatesDirectory);
    return result(sfera_catalog_remove(paths.views(), bytes(id)));
}
