#include "machine_service.h"
#include "machine_pkcs11.h"

#include <QCoreApplication>
#include <QDBusConnection>
#include <QDebug>
#include <QJsonDocument>
#include <QJsonObject>

#include <pwd.h>
#include <unistd.h>

int main(int argc, char **argv)
{
    if (::geteuid() == 0)
        return 1;

    QCoreApplication app(argc, argv);
    auto bus = QDBusConnection::systemBus();
    if (!bus.isConnected()) {
        qCritical("Sfera: system bus unavailable");
        return 1;
    }

    const auto *niti = ::getpwnam("niti");
    const std::optional<uint> nitiUid = niti && niti->pw_uid != 0
        ? std::optional<uint>(niti->pw_uid) : std::nullopt;
    const auto metadata = QStringLiteral("/var/lib/niti/credentials/metadata/sfera");
    SferaMachineKeys::Pkcs11Provider keys(metadata);
    MachineCertificateService service(
        bus,
        MachineCatalog(metadata, QStringLiteral("/var/lib/niti/credentials/certificates/sfera")),
        [](const QJsonObject &record) {
            qInfo().noquote() << "SferaAudit" << QJsonDocument(record).toJson(QJsonDocument::Compact);
        }, nitiUid, &keys);
    if (!service.registerObjects()
        || !bus.registerService(QStringLiteral("ru.medusa.sfera.MachineCertificates1"))) {
        qCritical("Sfera: could not register the machine certificate service");
        return 1;
    }
    return app.exec();
}
