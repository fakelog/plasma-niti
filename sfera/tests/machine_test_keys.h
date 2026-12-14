#pragma once

#include "certificate.h"
#include "machine_keys.h"

#include <openssl/evp.h>
#include <openssl/x509.h>

namespace {
class FixtureProvider final : public SferaMachineKeys::Provider {
    using Error = SferaMachineKeys::Error;
    using Key = std::shared_ptr<EVP_PKEY>;
    class Pinned final : public SferaMachineKeys::Binding {
    public:
        Pinned(Key key, bool corrupt) : m_key(std::move(key)), m_corrupt(corrupt) {}

        QByteArray publicKeyDer() const override
        {
            const auto size = i2d_PUBKEY(m_key.get(), nullptr);
            if (size <= 0)
                return {};
            QByteArray der(size, Qt::Uninitialized);
            auto *out = reinterpret_cast<unsigned char *>(der.data());
            return i2d_PUBKEY(m_key.get(), &out) == size ? der : QByteArray();
        }

        bool supports(const QString &scheme) const override
        {
            return scheme == (EVP_PKEY_is_a(m_key.get(), "RSA") ? "rsa-pkcs1-sha256" : "ecdsa-sha256");
        }

        Error sign(const QString &scheme, const QByteArray &message, QByteArray &signature) override
        {
            std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
            if (!supports(scheme) || !ctx
                || EVP_DigestSignInit(ctx.get(), nullptr, EVP_sha256(), nullptr, m_key.get()) != 1)
                return Error::Failed;
            signature.resize(EVP_PKEY_get_size(m_key.get()));
            size_t size = signature.size();
            if (EVP_DigestSign(ctx.get(), reinterpret_cast<unsigned char *>(signature.data()), &size,
                               reinterpret_cast<const unsigned char *>(message.constData()), message.size()) != 1)
                return Error::Failed;
            signature.resize(size);
            if (m_corrupt)
                signature[0] ^= 1;
            return Error::None;
        }
    private:
        Key m_key;
        bool m_corrupt;
    };

public:
    QByteArray generate(bool rsa)
    {
        key = Key(rsa ? EVP_PKEY_Q_keygen(nullptr, nullptr, "RSA", size_t(2048))
                      : EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "prime256v1"), EVP_PKEY_free);
        SferaCertificate::X509Ptr cert(X509_new(), X509_free);
        if (!key || !cert || X509_set_pubkey(cert.get(), key.get()) != 1
            || !X509_gmtime_adj(X509_getm_notBefore(cert.get()), 0)
            || !X509_gmtime_adj(X509_getm_notAfter(cert.get()), 3600)
            || X509_sign(cert.get(), key.get(), EVP_sha256()) <= 0)
            return {};
        const int size = i2d_X509(cert.get(), nullptr);
        if (size <= 0)
            return {};
        QByteArray der(size, Qt::Uninitialized);
        auto *cursor = reinterpret_cast<unsigned char *>(der.data());
        if (i2d_X509(cert.get(), &cursor) != size)
            return {};
        boundId = SferaCertificate::credentialId(der);
        return der;
    }

    Error resolve(const QByteArray &id, std::unique_ptr<SferaMachineKeys::Binding> &binding) override
    {
        if (id != boundId)
            return Error::NotBound;
        if (!available)
            return Error::ProviderUnavailable;
        binding = std::make_unique<Pinned>(key, corrupt);
        return Error::None;
    }

    void invalidate(const QByteArray &id) noexcept override
    {
        if (boundId == id)
            boundId.clear();
    }

    bool available = true;
    bool corrupt = false;
private:
    Key key;
    QByteArray boundId;
};
}
