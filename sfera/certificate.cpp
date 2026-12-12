#include "certificate.h"

#include <QCryptographicHash>
#include <QList>
#include <openssl/err.h>

#include <algorithm>
#include <array>
#include <climits>
#include <utility>

namespace SferaCertificate {
namespace {
constexpr qsizetype maxInput = 16 * 1024 * 1024;
constexpr QByteArrayView beginCertificate = "-----BEGIN CERTIFICATE-----";
constexpr QByteArrayView endCertificate = "-----END CERTIFICATE-----";

struct ClearCryptoErrors {
    ~ClearCryptoErrors() { ERR_clear_error(); }
};

QByteArray decodePem(QByteArrayView pem)
{
    if (pem.size() < beginCertificate.size() + endCertificate.size()
        || !pem.endsWith(endCertificate))
        return {};
    auto body = pem.sliced(beginCertificate.size(),
                           pem.size() - beginCertificate.size() - endCertificate.size());
    if (!body.startsWith('\n') && !body.startsWith('\r'))
        return {};
    if (!body.endsWith('\n') && !body.endsWith('\r'))
        return {};

    QByteArray encoded;
    encoded.reserve(body.size());
    for (const auto ch : body) {
        if (ch != '\n' && ch != '\r' && ch != ' ' && ch != '\t')
            encoded.append(ch);
    }
    auto decoded = QByteArray::fromBase64Encoding(std::move(encoded), QByteArray::AbortOnBase64DecodingErrors);
    return decoded ? std::move(decoded.decoded) : QByteArray{};
}

bool hasDerHeaders(QByteArrayView der)
{
    const auto *cursor = reinterpret_cast<const unsigned char *>(der.data());
    QList<const unsigned char *> ends{cursor + der.size()};
    while (!ends.isEmpty()) {
        const auto *end = ends.last();
        if (cursor == end) {
            ends.removeLast();
            continue;
        }

        const auto *start = cursor;
        long length = 0;
        int tag = 0, tagClass = 0;
        const auto flags = ASN1_get_object(&cursor, &length, &tag, &tagClass, end - cursor);
        if ((flags & ~V_ASN1_CONSTRUCTED) != 0
            || length < 0 || length > end - cursor
            || (tagClass == V_ASN1_UNIVERSAL && tag == V_ASN1_EOC))
            return false;

        std::array<unsigned char, 2 * (sizeof(int) + 2)> header;
        auto *encoded = header.data();
        ASN1_put_object(&encoded, flags, static_cast<int>(length), tag, tagClass);
        if (encoded - header.data() != cursor - start
            || !std::equal(header.data(), encoded, start))
            return false;

        if (flags & V_ASN1_CONSTRUCTED)
            ends.append(cursor + length);
        else
            cursor += length;
    }
    return true;
}

bool isDerName(const X509_NAME *name)
{
    const unsigned char *original = nullptr;
    size_t originalSize = 0;
    if (!name || X509_NAME_get0_der(name, &original, &originalSize) != 1)
        return false;

    const std::unique_ptr<X509_NAME, decltype(&X509_NAME_free)> rebuilt(X509_NAME_new(), X509_NAME_free);
    if (!rebuilt)
        return false;
    int previousSet = -1;
    for (int i = 0; i < X509_NAME_entry_count(name); ++i) {
        const auto *entry = X509_NAME_get_entry(name, i);
        const auto set = X509_NAME_ENTRY_set(entry);
        if (X509_NAME_add_entry(rebuilt.get(), entry, -1, i > 0 && set == previousSet ? -1 : 0) != 1)
            return false;
        previousSet = set;
    }

    const auto length = i2d_X509_NAME(rebuilt.get(), nullptr);
    if (length <= 0 || static_cast<size_t>(length) != originalSize)
        return false;
    QByteArray encoded(length, Qt::Uninitialized);
    auto *cursor = reinterpret_cast<unsigned char *>(encoded.data());
    return i2d_X509_NAME(rebuilt.get(), &cursor) == length
        && std::equal(original, original + originalSize, reinterpret_cast<const unsigned char *>(encoded.constData()));
}

bool isDer(X509 *certificate, QByteArrayView der)
{
    // Nested X.509 structures can retain their original ASN.1 encodings.
    if (!hasDerHeaders(der)
        || !isDerName(X509_get_issuer_name(certificate))
        || !isDerName(X509_get_subject_name(certificate))
        || i2d_re_X509_tbs(certificate, nullptr) <= 0)
        return false;
    const auto length = i2d_X509(certificate, nullptr);
    if (length <= 0 || length != der.size())
        return false;
    QByteArray encoded(length, Qt::Uninitialized);
    auto *cursor = reinterpret_cast<unsigned char *>(encoded.data());
    return i2d_X509(certificate, &cursor) == length && QByteArrayView(encoded) == der;
}
}

X509Ptr decodeCertificate(QByteArrayView der)
{
    if (der.isEmpty() || der.size() > LONG_MAX)
        return X509Ptr(nullptr, X509_free);
    auto *cursor = reinterpret_cast<const unsigned char *>(der.data());
    const auto *end = cursor + der.size();
    X509Ptr certificate(d2i_X509(nullptr, &cursor, der.size()), X509_free);
    if (cursor != end)
        certificate.reset();
    return certificate;
}

QByteArray credentialId(QByteArrayView der)
{
    return QByteArrayLiteral("sha256:") + QCryptographicHash::hash(der, QCryptographicHash::Sha256).toHex();
}

std::optional<PublicCertificate> parsePublicCertificate(QByteArrayView input)
{
    if (input.isEmpty() || input.size() > maxInput)
        return std::nullopt;
    const ClearCryptoErrors clearErrors;
    const auto trimmed = input.trimmed();
    auto der = trimmed.startsWith(beginCertificate) ? decodePem(trimmed) : input.toByteArray();
    const auto certificate = decodeCertificate(der);
    if (!certificate || !isDer(certificate.get(), der))
        return std::nullopt;
    auto id = credentialId(der);
    return PublicCertificate{std::move(der), std::move(id)};
}

}
