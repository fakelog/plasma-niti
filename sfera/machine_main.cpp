#include "machine_service.h"

#include <QCoreApplication>
#include <QDBusConnection>
#include <QDebug>
#include <QJsonDocument>
#include <QJsonObject>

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

    MachineCertificateService service(
        bus,
        MachineCatalog(QStringLiteral("/var/lib/niti/credentials/metadata/sfera"),
                       QStringLiteral("/var/lib/niti/credentials/certificates/sfera")),
        [](const QJsonObject &record) {
            qInfo().noquote() << "SferaAudit" << QJsonDocument(record).toJson(QJsonDocument::Compact);
        });
    if (!bus.registerObject(QStringLiteral("/ru/medusa/sfera/MachineCertificates1"), &service,
                            QDBusConnection::ExportAllSlots)
        || !bus.registerService(QStringLiteral("ru.medusa.sfera.MachineCertificates1"))) {
        qCritical("Sfera: could not register the machine certificate service");
        return 1;
    }
    return app.exec();
}
