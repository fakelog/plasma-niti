#include "machine_pkcs11.h"

#include <QFile>
#include <QRegularExpression>
#include <cerrno>
#include <cstring>
#include <limits.h>
#include <vector>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

namespace SferaMachineKeys {
namespace {
class Descriptor {
public:
    explicit Descriptor(int fd) : fd(fd) {}
    Descriptor(const Descriptor &) = delete;
    ~Descriptor() { if (fd >= 0) ::close(fd); }
    const int fd;
};

class TokenBinding final : public Binding {
public:
    explicit TokenBinding(int fd) : lock(fd) {}
    ~TokenBinding() override
    {
        if (session != CK_INVALID_HANDLE)
            module->C_CloseSession(session);
        if (loaded) {
            if (initialized)
                p11_kit_module_finalize(module);
            p11_kit_module_release(module);
        }
    }

    QByteArray publicKeyDer() const override { return spki; }
    bool supports(const QString &scheme) const override
    {
        return scheme == QStringLiteral("rsa-pkcs1-sha256");
    }

    Error open(const QByteArray &name, const QByteArray &serial, QByteArray id, CK_FUNCTION_LIST_PTR fixture)
    {
        module = fixture;
        if (!module) {
            const auto path = QByteArrayLiteral(SFERA_PKCS11_DIR "/") + name;
            module = p11_kit_module_load(path.constData(), 0);
            if (!module)
                return Error::ProviderUnavailable;
            loaded = true;
            initialized = p11_kit_module_initialize(module) == CKR_OK;
            if (!initialized)
                return Error::ProviderUnavailable;
        }

        CK_ULONG count = 0;
        if (module->C_GetSlotList(CK_TRUE, nullptr, &count) != CKR_OK || count == 0)
            return Error::ProviderUnavailable;
        std::vector<CK_SLOT_ID> ids(count);
        if (module->C_GetSlotList(CK_TRUE, ids.data(), &count) != CKR_OK || count > ids.size())
            return Error::ProviderUnavailable;
        std::optional<CK_SLOT_ID> selected;
        for (CK_ULONG i = 0; i < count; ++i) {
            CK_TOKEN_INFO info{};
            if (module->C_GetTokenInfo(ids[i], &info) != CKR_OK)
                return Error::ProviderUnavailable;
            if (std::memcmp(info.serialNumber, serial.constData(), sizeof(info.serialNumber)) != 0)
                continue;
            if (selected)
                return Error::Failed;
            selected = ids[i];
        }
        if (!selected)
            return Error::ProviderUnavailable;
        CK_MECHANISM_INFO info{};
        const auto mechanism = module->C_GetMechanismInfo(*selected, CKM_SHA256_RSA_PKCS, &info);
        if (mechanism == CKR_MECHANISM_INVALID || (mechanism == CKR_OK && !(info.flags & CKF_SIGN)))
            return Error::UnsupportedScheme;
        if (mechanism != CKR_OK)
            return Error::ProviderUnavailable;
        CK_SESSION_HANDLE opened = CK_INVALID_HANDLE;
        const auto result = module->C_OpenSession(*selected, CKF_SERIAL_SESSION, nullptr, nullptr, &opened);
        if (result == CKR_SESSION_COUNT)
            return Error::Busy;
        if (result != CKR_OK)
            return Error::ProviderUnavailable;
        session = opened;
        CK_OBJECT_CLASS objectClass = CKO_PRIVATE_KEY;
        CK_ATTRIBUTE filter[] = {
            {CKA_CLASS, &objectClass, sizeof(objectClass)},
            {CKA_ID, id.data(), static_cast<CK_ULONG>(id.size())},
        };
        if (module->C_FindObjectsInit(session, filter, std::size(filter)) != CKR_OK)
            return Error::ProviderUnavailable;
        // A token may return fewer objects than requested even when another match exists.
        CK_OBJECT_HANDLE other = CK_INVALID_HANDLE;
        CK_ULONG more = 0;
        const bool found = module->C_FindObjects(session, &object, 1, &count) == CKR_OK && count == 1
            && module->C_FindObjects(session, &other, 1, &more) == CKR_OK;
        if (module->C_FindObjectsFinal(session) != CKR_OK || !found)
            return Error::ProviderUnavailable;
        if (more)
            return Error::Failed;
        return readAttributes();
    }

    Error sign(const QString &scheme, const QByteArray &message, QByteArray &signature) override
    {
        if (!supports(scheme))
            return Error::UnsupportedScheme;
        CK_MECHANISM mechanism{CKM_SHA256_RSA_PKCS, nullptr, 0};
        const auto result = module->C_SignInit(session, &mechanism, object);
        if (result == CKR_OPERATION_ACTIVE)
            return Error::Busy;
        if (result != CKR_OK)
            return Error::ProviderUnavailable;
        // A PKCS#1 signature is at most as long as the DER containing the modulus.
        CK_ULONG size = spki.size();
        signature.resize(size);
        auto input = message;
        if (module->C_Sign(session, reinterpret_cast<CK_BYTE_PTR>(input.data()), input.size(),
                           reinterpret_cast<CK_BYTE_PTR>(signature.data()), &size) != CKR_OK
            || size == 0 || size > static_cast<CK_ULONG>(signature.size()))
            return Error::ProviderUnavailable;
        signature.resize(size);
        return Error::None;
    }

private:
    Error readAttributes()
    {
        CK_KEY_TYPE type{};
        CK_BBOOL sensitive{}, extractable{}, sign{}, always{};
        CK_ATTRIBUTE attributes[] = {
            {CKA_KEY_TYPE, &type, sizeof(type)},
            {CKA_SENSITIVE, &sensitive, sizeof(sensitive)},
            {CKA_EXTRACTABLE, &extractable, sizeof(extractable)},
            {CKA_SIGN, &sign, sizeof(sign)},
            {CKA_ALWAYS_AUTHENTICATE, &always, sizeof(always)},
        };
        if (module->C_GetAttributeValue(session, object, attributes, std::size(attributes)) != CKR_OK)
            return Error::ProviderUnavailable;
        for (auto &attr : attributes)
            if (attr.ulValueLen != (attr.type == CKA_KEY_TYPE ? sizeof(type) : sizeof(CK_BBOOL)))
                return Error::Failed;
        if (sensitive != CK_TRUE || extractable != CK_FALSE || always != CK_FALSE)
            return Error::ProviderUnavailable;
        if (type != CKK_RSA || sign != CK_TRUE)
            return Error::UnsupportedScheme;
        CK_ATTRIBUTE key{CKA_PUBLIC_KEY_INFO, nullptr, 0};
        if (module->C_GetAttributeValue(session, object, &key, 1) != CKR_OK
            || !key.ulValueLen || key.ulValueLen > 16 * 1024 * 1024)
            return Error::ProviderUnavailable;
        spki.resize(key.ulValueLen);
        key.pValue = spki.data();
        if (module->C_GetAttributeValue(session, object, &key, 1) != CKR_OK
            || key.ulValueLen != static_cast<CK_ULONG>(spki.size()))
            return Error::ProviderUnavailable;
        return Error::None;
    }

    Descriptor lock;
    CK_FUNCTION_LIST_PTR module = nullptr;
    bool loaded = false;
    bool initialized = false;
    CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE object = CK_INVALID_HANDLE;
    QByteArray spki;
};
}

Error Pkcs11Provider::resolve(const QByteArray &id, std::unique_ptr<Binding> &binding)
{
    binding.reset();
    static const QRegularExpression canonicalId(QStringLiteral("\\Asha256:[a-f0-9]{64}\\z"));
    if (!canonicalId.match(QString::fromLatin1(id)).hasMatch())
        return Error::Failed;
    const int flags = O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK;
    const Descriptor directory(::open(QFile::encodeName(m_metadata).constData(), flags | O_DIRECTORY));
    struct stat st{};
    if (directory.fd < 0 || ::fstat(directory.fd, &st) || st.st_uid != ::geteuid() || (st.st_mode & 0077))
        return Error::StorageUnavailable;
    const int index = ::openat(directory.fd, "catalog.sqlite3", flags);
    if (index < 0)
        return Error::StorageUnavailable;
    auto token = std::make_unique<TokenBinding>(index);
    if (::fstat(index, &st) || !S_ISREG(st.st_mode) || st.st_uid != ::geteuid() || st.st_nlink != 1)
        return Error::StorageUnavailable;
    if (::flock(index, LOCK_EX | LOCK_NB))
        return errno == EWOULDBLOCK ? Error::Busy : Error::StorageUnavailable;
    const auto file = id.mid(7) + ".binding";
    const Descriptor policy(::openat(directory.fd, file.constData(), flags));
    if (policy.fd < 0)
        return errno == ENOENT ? Error::NotBound : Error::StorageUnavailable;
    const uid_t admin = m_fixture ? ::geteuid() : 0;
    if (::fstat(policy.fd, &st) || !S_ISREG(st.st_mode) || st.st_nlink != 1
        || st.st_uid != admin || st.st_gid != ::getegid() || (st.st_mode & 07777) != 0640)
        return Error::StorageUnavailable;
    char bytes[sizeof("v1 ") + 71 + NAME_MAX + 32 + 510 + 5];
    const auto size = ::read(policy.fd, bytes, sizeof(bytes));
    if (size <= 0 || size != st.st_size || size == sizeof(bytes))
        return Error::StorageUnavailable;
    const QByteArray line(bytes, size);
    static const QRegularExpression format(QStringLiteral(
        "\\Av1 (sha256:[a-f0-9]{64}) ([A-Za-z0-9_-][A-Za-z0-9_.-]*\\.so) ([a-f0-9]{32}) ((?:[a-f0-9]{2}){1,255})\\n\\z"));
    const auto match = format.match(QString::fromLatin1(line));
    if (!match.hasMatch() || match.captured(1).toLatin1() != id || match.capturedLength(2) > NAME_MAX)
        return Error::Failed;
    const auto result = token->open(match.captured(2).toLatin1(), QByteArray::fromHex(match.captured(3).toLatin1()),
                                    QByteArray::fromHex(match.captured(4).toLatin1()), m_fixture);
    if (result == Error::None)
        binding = std::move(token);
    return result;
}
}
