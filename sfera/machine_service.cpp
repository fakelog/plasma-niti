#include "machine_service.h"

#include "machine_authorization.h"

#include <QDBusMessage>
#include <QJsonValue>
#include <QVariant>
#include <QVariantList>

#include <algorithm>
#include <array>
#include <cerrno>
#include <utility>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace {
using Error = MachineCatalog::Error;

constexpr qsizetype maxInputSize = 16 * 1024 * 1024;
constexpr auto errorPrefix = "ru.medusa.sfera.Error.";

const char *errorCode(Error error)
{
    switch (error) {
    case Error::None: return nullptr;
    case Error::InvalidInput: return "InvalidInput";
    case Error::InvalidCertificate: return "InvalidCertificate";
    case Error::NotFound: return "NotFound";
    case Error::StorageUnavailable: return "StorageUnavailable";
    case Error::Failed: return "Failed";
    }
    return "Failed";
}

// The bound is enforced on the bytes actually read, so a sparse or growing
// file cannot pass the check through its reported size; one byte of headroom
// past the documented limit is enough to detect an overflow.
enum class Input { Ok, Invalid, Failed };

Input readInput(const QDBusUnixFileDescriptor &descriptor, QByteArray &contents)
{
    const int fd = descriptor.fileDescriptor();
    const auto flags = ::fcntl(fd, F_GETFL);
    const auto access = flags & O_ACCMODE;
    struct stat status {};
    if (flags < 0 || (flags & O_PATH) != 0 || (access != O_RDONLY && access != O_RDWR) || ::fstat(fd, &status) != 0
        || !S_ISREG(status.st_mode))
        return Input::Invalid;
    std::array<char, 16384> buffer;
    for (;;) {
        const auto room = static_cast<size_t>(maxInputSize + 1 - contents.size());
        const auto count = ::pread(fd, buffer.data(), std::min(buffer.size(), room),
                                   static_cast<off_t>(contents.size()));
        if (count < 0) {
            if (errno == EINTR)
                continue;
            return Input::Failed;
        }
        if (count == 0)
            return Input::Ok;
        contents.append(buffer.data(), static_cast<qsizetype>(count));
        if (contents.size() > maxInputSize)
            return Input::Invalid;
    }
}

struct Outcome {
    Outcome() = default;
    explicit Outcome(const char *result)
        : code(result)
    {
    }

    const char *code = nullptr;
    QString confirmedId;
    QVariantList reply;
};

void settle(const QDBusConnection &bus, const MachineCertificateService::Audit &audit, const QDBusMessage &call,
            const char *action, const Authorization &authorization, const Outcome &outcome)
{
    if (audit) {
        QJsonObject fields;
        fields.insert(QStringLiteral("action"), QString::fromLatin1(action));
        fields.insert(QStringLiteral("uid"), authorization.uid
                          ? QJsonValue(static_cast<qint64>(*authorization.uid))
                          : QJsonValue(QJsonValue::Null));
        fields.insert(QStringLiteral("session_id"), QJsonValue(QJsonValue::Null));
        fields.insert(QStringLiteral("sender"), call.service());
        if (!outcome.confirmedId.isEmpty())
            fields.insert(QStringLiteral("credential_id"), outcome.confirmedId);
        fields.insert(QStringLiteral("result"),
                      QString::fromLatin1(outcome.code ? outcome.code : "Success"));
        audit(fields);
    }
    if (outcome.code)
        bus.send(call.createErrorReply(QLatin1String(errorPrefix) + QLatin1String(outcome.code),
                                       QLatin1String(outcome.code)));
    else
        bus.send(call.createReply(outcome.reply));
}
}

MachineCertificateService::MachineCertificateService(QDBusConnection bus, MachineCatalog catalog, Audit audit,
                                                     std::optional<uint> nitiUid, SferaMachineKeys::Provider *keys)
    : m_bus(std::move(bus))
    , m_catalog(std::move(catalog))
    , m_audit(std::move(audit))
    , m_nitiUid(nitiUid)
    , m_keys(keys)
    , m_keyService(*this)
{
}

bool MachineCertificateService::registerObjects()
{
    return m_bus.registerObject(QStringLiteral("/ru/medusa/sfera/MachineCertificates1"),
                                this, QDBusConnection::ExportAllSlots)
        && m_bus.registerObject(QStringLiteral("/ru/medusa/sfera/MachineKeys1"),
                                &m_keyService, QDBusConnection::ExportAllSlots);
}

MachineKeyService::MachineKeyService(MachineCertificateService &service)
    : m_service(service)
{
}

QStringList MachineKeyService::GetBinding(const QString &certId)
{
    dispatch(certId, std::nullopt, {});
    return {};
}

QByteArray MachineKeyService::Sign(const QString &certId, const QString &scheme, const QByteArray &data)
{
    dispatch(certId, scheme, data);
    return {};
}

void MachineKeyService::dispatch(const QString &certId, std::optional<QString> scheme, const QByteArray &data)
{
    const auto call = message();
    setDelayedReply(true);
    const auto *action = scheme ? SferaMachineAction::Sign : SferaMachineAction::Binding;
    authorizeMachineSfera(m_service.m_bus, call, action, this,
        [this, call, action, certId, scheme, data](Authorization authorization) {
            Outcome outcome;
            const auto finish = [&](const char *code) {
                outcome.code = code;
                settle(m_service.m_bus, m_service.m_audit, call, action, authorization, outcome);
            };
            if (!authorization.allowed)
                return finish("Denied");
            if (scheme && (scheme->isEmpty() || data.isEmpty() || data.size() > maxInputSize))
                return finish("InvalidInput");
            const auto id = certId.toUtf8();
            QByteArray der;
            if (const auto *error = errorCode(m_service.m_catalog.get(id, der)))
                return finish(error);
            outcome.confirmedId = certId;
            if (!m_service.m_keys)
                return finish("NotBound");
            QString allowed;
            QByteArray signature;
            using KeyError = SferaMachineKeys::Error;
            switch (SferaMachineKeys::execute(*m_service.m_keys, id, der, scheme, data, allowed, signature)) {
            case KeyError::None:
                outcome.reply = {scheme ? QVariant(signature) : QVariant(QStringList{allowed})};
                return finish(nullptr);
            case KeyError::NotBound: return finish("NotBound");
            case KeyError::StorageUnavailable: return finish("StorageUnavailable");
            case KeyError::ProviderUnavailable: return finish("ProviderUnavailable");
            case KeyError::UnsupportedScheme: return finish("UnsupportedScheme");
            case KeyError::Busy: return finish("Busy");
            case KeyError::Failed: return finish("Failed");
            }
        }, m_service.m_nitiUid);
}

QStringList MachineCertificateService::ListCertificates(const QString &after, uint limit)
{
    const auto call = message();
    setDelayedReply(true);
    authorizeMachineSfera(m_bus, call, SferaMachineAction::Read, this,
                          [this, call, after, limit](Authorization authorization) {
        if (!authorization.allowed) {
            settle(m_bus, m_audit, call, SferaMachineAction::Read, authorization, Outcome("Denied"));
            return;
        }
        QList<QByteArray> ids;
        Outcome outcome;
        outcome.code = errorCode(m_catalog.list(after.toUtf8(), static_cast<quint32>(limit), ids));
        if (!outcome.code) {
            QStringList page;
            page.reserve(ids.size());
            for (const auto &id : ids)
                page.append(QString::fromUtf8(id));
            outcome.reply = {QVariant::fromValue(page)};
        }
        settle(m_bus, m_audit, call, SferaMachineAction::Read, authorization, outcome);
    }, m_nitiUid);
    return {};
}

QByteArray MachineCertificateService::GetCertificate(const QString &credentialId)
{
    const auto call = message();
    setDelayedReply(true);
    authorizeMachineSfera(m_bus, call, SferaMachineAction::Read, this,
                          [this, call, credentialId](Authorization authorization) {
        if (!authorization.allowed) {
            settle(m_bus, m_audit, call, SferaMachineAction::Read, authorization, Outcome("Denied"));
            return;
        }
        QByteArray der;
        Outcome outcome;
        outcome.code = errorCode(m_catalog.get(credentialId.toUtf8(), der));
        if (!outcome.code) {
            outcome.confirmedId = credentialId;
            outcome.reply = {QVariant::fromValue(der)};
        }
        settle(m_bus, m_audit, call, SferaMachineAction::Read, authorization, outcome);
    }, m_nitiUid);
    return {};
}

QString MachineCertificateService::ImportCertificate(const QDBusUnixFileDescriptor &certificate)
{
    const auto call = message();
    setDelayedReply(true);
    authorizeMachineSfera(m_bus, call, SferaMachineAction::Import, this,
                          [this, call, certificate](Authorization authorization) {
        if (!authorization.allowed) {
            settle(m_bus, m_audit, call, SferaMachineAction::Import, authorization, Outcome("Denied"));
            return;
        }
        QByteArray contents;
        const auto input = readInput(certificate, contents);
        if (input != Input::Ok) {
            settle(m_bus, m_audit, call, SferaMachineAction::Import, authorization,
                   Outcome(input == Input::Invalid ? "InvalidInput" : "Failed"));
            return;
        }
        // Only the validated bytes reach storage: format, chain and key
        // material are decided by the catalog, never by this adapter.
        QByteArray id;
        Outcome outcome;
        outcome.code = errorCode(m_catalog.importCertificate(contents, id));
        if (!outcome.code) {
            outcome.confirmedId = QString::fromUtf8(id);
            outcome.reply = {outcome.confirmedId};
        }
        settle(m_bus, m_audit, call, SferaMachineAction::Import, authorization, outcome);
    });
    return {};
}

void MachineCertificateService::DeleteCertificate(const QString &credentialId)
{
    const auto call = message();
    setDelayedReply(true);
    authorizeMachineSfera(m_bus, call, SferaMachineAction::Delete, this,
                          [this, call, credentialId](Authorization authorization) {
        if (!authorization.allowed) {
            settle(m_bus, m_audit, call, SferaMachineAction::Delete, authorization, Outcome("Denied"));
            return;
        }
        Outcome outcome;
        outcome.code = errorCode(m_catalog.remove(credentialId.toUtf8()));
        if (!outcome.code) {
            if (m_keys)
                m_keys->invalidate(credentialId.toUtf8());
            outcome.confirmedId = credentialId;
        }
        settle(m_bus, m_audit, call, SferaMachineAction::Delete, authorization, outcome);
    });
}
