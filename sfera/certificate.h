#pragma once

#include <QByteArray>
#include <QByteArrayView>
#include <openssl/x509.h>

#include <memory>
#include <optional>

namespace SferaCertificate {

using X509Ptr = std::unique_ptr<X509, decltype(&X509_free)>;

X509Ptr decodeCertificate(QByteArrayView der);
QByteArray credentialId(QByteArrayView der);

struct PublicCertificate {
    QByteArray der;
    QByteArray id;
};

std::optional<PublicCertificate> parsePublicCertificate(QByteArrayView input);

}
