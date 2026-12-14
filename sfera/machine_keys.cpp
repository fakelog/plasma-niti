#include "machine_keys.h"
#include "certificate.h"

#include <openssl/evp.h>
#include <openssl/x509v3.h>

namespace SferaMachineKeys {
Error execute(Provider &provider, const QByteArray &id, const QByteArray &der,
              const std::optional<QString> &requested, const QByteArray &data,
              QString &scheme, QByteArray &signature)
{
    auto cert = SferaCertificate::decodeCertificate(der);
    if (!cert || SferaCertificate::credentialId(der) != id)
        return Error::Failed;
    auto *key = X509_get0_pubkey(cert.get());
    if (!key)
        return Error::Failed;

    std::unique_ptr<Binding> binding;
    const auto resolved = provider.resolve(id, binding);
    if (resolved != Error::None)
        return resolved;
    const int length = i2d_PUBKEY(key, nullptr);
    if (!binding || length <= 0)
        return Error::Failed;
    QByteArray spki(length, Qt::Uninitialized);
    auto *cursor = reinterpret_cast<unsigned char *>(spki.data());
    if (i2d_PUBKEY(key, &cursor) != length || spki != binding->publicKeyDer())
        return Error::Failed;

    int critical = -1;
    std::unique_ptr<ASN1_BIT_STRING, decltype(&ASN1_BIT_STRING_free)> usage(
        static_cast<ASN1_BIT_STRING *>(X509_get_ext_d2i(cert.get(), NID_key_usage, &critical, nullptr)),
        ASN1_BIT_STRING_free);
    if (!usage && critical != -1)
        return Error::Failed;
    if (usage && !ASN1_BIT_STRING_get_bit(usage.get(), 0))
        return Error::UnsupportedScheme;

    if (EVP_PKEY_is_a(key, "RSA"))
        scheme = QStringLiteral("rsa-pkcs1-sha256");
    else if (EVP_PKEY_is_a(key, "EC"))
        scheme = QStringLiteral("ecdsa-sha256");
    else
        return Error::UnsupportedScheme;
    if ((requested && *requested != scheme) || !binding->supports(scheme))
        return Error::UnsupportedScheme;
    if (!requested)
        return Error::None;

    QByteArray candidate;
    const auto result = binding->sign(scheme, data, candidate);
    if (result != Error::None)
        return result;
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    if (!ctx || candidate.isEmpty()
        || EVP_DigestVerifyInit(ctx.get(), nullptr, EVP_sha256(), nullptr, key) != 1
        || EVP_DigestVerify(ctx.get(), reinterpret_cast<const unsigned char *>(candidate.constData()),
                            candidate.size(), reinterpret_cast<const unsigned char *>(data.constData()),
                            data.size()) != 1)
        return Error::Failed;
    signature = std::move(candidate);
    return Error::None;
}
}
