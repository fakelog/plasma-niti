#include <libsecret/secret.h>

#include "store.h"

#include <QCryptographicHash>

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pkcs12.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>

#include <cstring>
#include <memory>
#include <optional>

namespace {
using Error = Store::Error;

template<typename T, auto Free>
using Ptr = std::unique_ptr<T, std::integral_constant<decltype(Free), Free>>;

constexpr auto schemaName = "ru.medusa.sfera.Credentials1";
constexpr auto privateKeyType = "application/octet-stream";
constexpr auto encryptedAlgorithm = "dh-ietf1024-sha256-aes128-cbc-pkcs7";

struct GErrorOwner {
    GError *value = nullptr;
    ~GErrorOwner() { g_clear_error(&value); }
};

struct ClearCryptoErrors {
    ~ClearCryptoErrors() { ERR_clear_error(); }
};

struct WipeBytes {
    QByteArray bytes;
    ~WipeBytes() { OPENSSL_cleanse(bytes.data(), bytes.size()); }
};

struct ItemList {
    GList *items;
    ~ItemList() { g_list_free_full(items, g_object_unref); }
};

struct Collection {
    Ptr<SecretService, g_object_unref> service;
    Ptr<SecretCollection, g_object_unref> collection;
};

enum class Access { Metadata, Mutation, Secret };

Collection openCollection(Access access)
{
    GErrorOwner error;
    Collection result;
    result.service.reset(secret_service_get_sync(access == Access::Secret ? SECRET_SERVICE_OPEN_SESSION
                                                                         : SECRET_SERVICE_NONE,
                                                 nullptr, &error.value));
    if (!result.service)
        return {};
    if (access == Access::Secret) {
        const char *algorithm = secret_service_get_session_algorithms(result.service.get());
        if (!algorithm || std::strcmp(algorithm, encryptedAlgorithm) != 0)
            return {};
    }
    result.collection.reset(secret_collection_for_alias_sync(result.service.get(), "default",
                                                             SECRET_COLLECTION_NONE, nullptr, &error.value));
    if (!result.collection)
        return {};
    if (access == Access::Metadata)
        return result;
    const Ptr<SecretCollection, g_object_unref> session(secret_collection_for_alias_sync(
        result.service.get(), "session", SECRET_COLLECTION_NONE, nullptr, &error.value));
    if (error.value || secret_collection_get_locked(result.collection.get())
        || (session && std::strcmp(g_dbus_proxy_get_object_path(G_DBUS_PROXY(session.get())),
                                  g_dbus_proxy_get_object_path(G_DBUS_PROXY(result.collection.get()))) == 0))
        return {};
    return result;
}

Ptr<GHashTable, g_hash_table_unref> attributes(const QByteArray &id = {})
{
    Ptr<GHashTable, g_hash_table_unref> values(g_hash_table_new_full(g_str_hash, g_str_equal, g_free, g_free));
    g_hash_table_insert(values.get(), g_strdup("xdg:schema"), g_strdup(schemaName));
    if (!id.isEmpty())
        g_hash_table_insert(values.get(), g_strdup("credential_id"), g_strdup(id.constData()));
    return values;
}

QByteArray credentialId(QByteArrayView der)
{
    return QByteArrayLiteral("sha256:") + QCryptographicHash::hash(der, QCryptographicHash::Sha256).toHex();
}

Ptr<X509, X509_free> decodeCertificate(QByteArrayView der)
{
    auto cursor = reinterpret_cast<const unsigned char *>(der.data());
    const auto end = cursor + der.size();
    Ptr<X509, X509_free> certificate(d2i_X509(nullptr, &cursor, der.size()));
    if (cursor != end)
        return {};
    return certificate;
}

QByteArray itemCertificate(SecretItem *item)
{
    Ptr<GHashTable, g_hash_table_unref> values(secret_item_get_attributes(item));
    if (!values)
        return {};
    const auto id = static_cast<const char *>(g_hash_table_lookup(values.get(), "credential_id"));
    const auto encoded = static_cast<const char *>(g_hash_table_lookup(values.get(), "certificate_der"));
    if (!id || !encoded)
        return {};
    const auto der = QByteArray::fromBase64Encoding(QByteArray(encoded), QByteArray::AbortOnBase64DecodingErrors);
    if (!der || der.decoded.isEmpty() || credentialId(der.decoded) != id)
        return {};
    return der.decoded;
}
}

Store::Error Store::import(QByteArrayView container, QByteArrayView password, QString &id) const
{
    const ClearCryptoErrors clearErrors;
    if (container.isEmpty())
        return Error::InvalidContainer;
    auto cursor = reinterpret_cast<const unsigned char *>(container.data());
    Ptr<PKCS12, PKCS12_free> p12(d2i_PKCS12(nullptr, &cursor, container.size()));
    if (!p12 || cursor != reinterpret_cast<const unsigned char *>(container.end()) || !PKCS12_mac_present(p12.get()))
        return Error::InvalidContainer;
    if (password.contains('\0'))
        return Error::InvalidPassword;

    EVP_PKEY *rawKey = nullptr;
    X509 *rawCertificate = nullptr;
    {
        const WipeBytes pass{QByteArray(password.data(), password.size())};
        if (PKCS12_verify_mac(p12.get(), pass.bytes.constData(), pass.bytes.size()) != 1
            && (!password.isEmpty() || PKCS12_verify_mac(p12.get(), nullptr, 0) != 1))
            return Error::InvalidPassword;
        const int parsed = PKCS12_parse(p12.get(), pass.bytes.constData(), &rawKey, &rawCertificate, nullptr);
        if (parsed != 1) {
            EVP_PKEY_free(rawKey);
            X509_free(rawCertificate);
            return Error::InvalidContainer;
        }
    }
    Ptr<EVP_PKEY, EVP_PKEY_free> key(rawKey);
    Ptr<X509, X509_free> certificate(rawCertificate);
    if (!key || !certificate || X509_check_private_key(certificate.get(), key.get()) != 1)
        return Error::InvalidContainer;
    const int certificateLength = i2d_X509(certificate.get(), nullptr);
    if (certificateLength <= 0)
        return Error::InvalidContainer;
    QByteArray der(certificateLength, Qt::Uninitialized);
    auto output = reinterpret_cast<unsigned char *>(der.data());
    if (i2d_X509(certificate.get(), &output) != certificateLength)
        return Error::InvalidContainer;
    const auto candidateId = credentialId(der);

    const auto storage = openCollection(Access::Secret);
    if (!storage.collection)
        return Error::Unavailable;
    const auto values = attributes(candidateId);
    GErrorOwner error;
    const ItemList existing{secret_collection_search_sync(storage.collection.get(), nullptr, values.get(),
                                                         SECRET_SEARCH_ALL, nullptr, &error.value)};
    if (error.value)
        return Error::Unavailable;
    if (existing.items)
        return Error::AlreadyExists;

    const int keyLength = i2d_PrivateKey(key.get(), nullptr);
    if (keyLength <= 0)
        return Error::UnsupportedKey;
    WipeBytes keyDer{QByteArray(keyLength, Qt::Uninitialized)};
    output = reinterpret_cast<unsigned char *>(keyDer.bytes.data());
    if (i2d_PrivateKey(key.get(), &output) != keyLength)
        return Error::Failed;
    const Ptr<SecretValue, secret_value_unref> secret(secret_value_new(keyDer.bytes.constData(),
                                                                     keyDer.bytes.size(), privateKeyType));
    const auto encoded = der.toBase64();
    g_hash_table_insert(values.get(), g_strdup("certificate_der"), g_strdup(encoded.constData()));
    const auto label = QByteArrayLiteral("Sfera ") + candidateId;
    const Ptr<SecretItem, g_object_unref> item(secret_item_create_sync(storage.collection.get(), nullptr, values.get(),
                                                                     label.constData(), secret.get(),
                                                                     SECRET_ITEM_CREATE_NONE, nullptr, &error.value));
    if (!item)
        return Error::Unavailable;
    id = QString::fromLatin1(candidateId);
    return Error::None;
}

Store::Error Store::list(QList<QByteArray> &certificates) const
{
    const ClearCryptoErrors clearErrors;
    const auto storage = openCollection(Access::Metadata);
    if (!storage.collection)
        return Error::Unavailable;
    const auto values = attributes();
    GErrorOwner error;
    const ItemList found{secret_collection_search_sync(storage.collection.get(), nullptr, values.get(),
                                                      SECRET_SEARCH_ALL, nullptr, &error.value)};
    if (error.value)
        return Error::Unavailable;
    QList<QByteArray> result;
    for (auto item = found.items; item; item = item->next) {
        auto der = itemCertificate(SECRET_ITEM(item->data));
        if (der.isEmpty() || !decodeCertificate(der))
            return Error::Failed;
        result.append(std::move(der));
    }
    certificates = std::move(result);
    return Error::None;
}

Store::Error Store::sign(const QString &id, QByteArrayView data, QByteArray &signature) const
{
    const ClearCryptoErrors clearErrors;
    const auto storage = openCollection(Access::Secret);
    if (!storage.collection)
        return Error::Unavailable;
    const auto values = attributes(id.toLatin1());
    GErrorOwner error;
    const ItemList found{secret_collection_search_sync(storage.collection.get(), nullptr, values.get(),
                                                      SECRET_SEARCH_ALL, nullptr, &error.value)};
    if (error.value)
        return Error::Unavailable;
    if (!found.items)
        return Error::NotFound;
    if (found.items->next)
        return Error::Failed;
    auto item = SECRET_ITEM(found.items->data);
    const auto der = itemCertificate(item);
    if (der.isEmpty() || credentialId(der) != id.toLatin1())
        return Error::Failed;
    const auto certificate = decodeCertificate(der);
    if (!certificate)
        return Error::Failed;
    if (secret_item_get_locked(item) || !secret_item_load_secret_sync(item, nullptr, &error.value))
        return Error::Unavailable;
    const Ptr<SecretValue, secret_value_unref> secret(secret_item_get_secret(item));
    if (!secret || std::strcmp(secret_value_get_content_type(secret.get()), privateKeyType) != 0)
        return Error::Failed;
    gsize keyLength = 0;
    auto cursor = reinterpret_cast<const unsigned char *>(secret_value_get(secret.get(), &keyLength));
    if (!cursor || keyLength == 0 || keyLength > static_cast<gsize>(G_MAXLONG))
        return Error::Failed;
    const auto end = cursor + keyLength;
    const Ptr<EVP_PKEY, EVP_PKEY_free> key(d2i_AutoPrivateKey(nullptr, &cursor, static_cast<long>(keyLength)));
    if (!key || cursor != end || X509_check_private_key(certificate.get(), key.get()) != 1)
        return Error::Failed;

    const auto type = EVP_PKEY_base_id(key.get());
    if (type != EVP_PKEY_RSA && type != EVP_PKEY_EC)
        return Error::UnsupportedKey;
    const Ptr<EVP_MD_CTX, EVP_MD_CTX_free> digest(EVP_MD_CTX_new());
    EVP_PKEY_CTX *signer = nullptr;
    if (!digest || EVP_DigestSignInit(digest.get(), &signer, EVP_sha256(), nullptr, key.get()) != 1
        || (type == EVP_PKEY_RSA && EVP_PKEY_CTX_set_rsa_padding(signer, RSA_PKCS1_PADDING) <= 0))
        return Error::Failed;
    size_t size = 0;
    const auto input = reinterpret_cast<const unsigned char *>(data.data());
    if (EVP_DigestSign(digest.get(), nullptr, &size, input, data.size()) != 1)
        return Error::Failed;
    QByteArray result(static_cast<qsizetype>(size), Qt::Uninitialized);
    if (EVP_DigestSign(digest.get(), reinterpret_cast<unsigned char *>(result.data()), &size, input, data.size()) != 1)
        return Error::Failed;
    result.resize(static_cast<qsizetype>(size));
    signature = std::move(result);
    return Error::None;
}

Store::Error Store::remove(const QString &id) const
{
    const ClearCryptoErrors clearErrors;
    const auto storage = openCollection(Access::Mutation);
    if (!storage.collection)
        return Error::Unavailable;
    auto collection = storage.collection.get();
    const auto collectionPath = g_dbus_proxy_get_object_path(G_DBUS_PROXY(collection));
    const auto values = attributes(id.toLatin1());
    GErrorOwner error;
    const ItemList found{secret_collection_search_sync(collection, nullptr, values.get(),
                                                      SECRET_SEARCH_ALL, nullptr, &error.value)};
    if (error.value)
        return Error::Unavailable;
    if (!found.items)
        return Error::NotFound;
    if (found.items->next)
        return Error::Failed;
    auto item = SECRET_ITEM(found.items->data);
    const auto der = itemCertificate(item);
    if (der.isEmpty() || credentialId(der) != id.toLatin1() || !decodeCertificate(der))
        return Error::Failed;

    // Deleting through the pinned item is not conditional on the aliases the
    // collection was resolved through, so re-read them and refuse on change.
    const auto alias = [&](const char *name) -> std::optional<bool> {
        GErrorOwner probe;
        const Ptr<SecretCollection, g_object_unref> resolved(secret_collection_for_alias_sync(
            storage.service.get(), name, SECRET_COLLECTION_NONE, nullptr, &probe.value));
        if (probe.value)
            return std::nullopt;
        return resolved
            && std::strcmp(g_dbus_proxy_get_object_path(G_DBUS_PROXY(resolved.get())), collectionPath) == 0;
    };
    const auto isDefault = alias("default");
    const auto isSession = alias("session");
    if (!isDefault || !isSession)
        return Error::Unavailable;
    if (!*isDefault || *isSession)
        return Error::Failed;
    if (secret_item_get_locked(item) || secret_collection_get_locked(collection))
        return Error::Unavailable;
    if (!secret_item_delete_sync(item, nullptr, &error.value))
        return g_error_matches(error.value, SECRET_ERROR, SECRET_ERROR_NO_SUCH_OBJECT) ? Error::NotFound
                                                                                     : Error::Unavailable;
    return Error::None;
}
