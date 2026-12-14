#pragma once

#include <QByteArray>
#include <QString>
#include <memory>
#include <optional>

namespace SferaMachineKeys {

enum class Error { None, NotBound, StorageUnavailable, ProviderUnavailable, Busy, UnsupportedScheme, Failed };

// A binding pins one provider object until verification has finished.
class Binding {
public:
    virtual ~Binding() = default;
    virtual QByteArray publicKeyDer() const = 0;
    virtual bool supports(const QString &scheme) const = 0;
    virtual Error sign(const QString &scheme, const QByteArray &message, QByteArray &signature) = 0;
};

class Provider {
public:
    virtual ~Provider() = default;
    virtual Error resolve(const QByteArray &id, std::unique_ptr<Binding> &binding) = 0;
    virtual void invalidate(const QByteArray &id) noexcept = 0;
};

Error execute(Provider &provider, const QByteArray &id, const QByteArray &der,
              const std::optional<QString> &requested, const QByteArray &data,
              QString &scheme, QByteArray &signature);
}
