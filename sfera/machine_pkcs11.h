#pragma once

#include "machine_keys.h"
#include <p11-kit/p11-kit.h>

namespace SferaMachineKeys {
class Pkcs11Provider final : public Provider {
public:
    explicit Pkcs11Provider(QString metadata, CK_FUNCTION_LIST_PTR fixture = nullptr)
        : m_metadata(std::move(metadata)), m_fixture(fixture) {}

    Error resolve(const QByteArray &id, std::unique_ptr<Binding> &binding) override;
    // Persistent revocation is part of the catalog commit, not a post-commit callback.
    void invalidate(const QByteArray &) noexcept override {}

private:
    const QString m_metadata;
    CK_FUNCTION_LIST_PTR const m_fixture;
};
}
