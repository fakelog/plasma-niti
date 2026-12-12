#pragma once

#include "machine_catalog.h"

#include <QByteArray>
#include <QDBusConnection>
#include <QDBusContext>
#include <QDBusUnixFileDescriptor>
#include <QJsonObject>
#include <QObject>
#include <QStringList>

#include <functional>

class MachineCertificateService final : public QObject, protected QDBusContext {
    Q_OBJECT
    Q_CLASSINFO("D-Bus Interface", "ru.medusa.sfera.MachineCertificates1")

public:
    using Audit = std::function<void(const QJsonObject &)>;

    MachineCertificateService(QDBusConnection bus, MachineCatalog catalog, Audit audit);

public slots:
    QStringList ListCertificates(const QString &after, uint limit);
    QByteArray GetCertificate(const QString &credentialId);
    QString ImportCertificate(const QDBusUnixFileDescriptor &certificate);
    void DeleteCertificate(const QString &credentialId);

private:
    QDBusConnection m_bus;
    MachineCatalog m_catalog;
    Audit m_audit;
};
