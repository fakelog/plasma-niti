#pragma once

#include "machine_catalog.h"
#include "machine_keys.h"

#include <QByteArray>
#include <QDBusConnection>
#include <QDBusContext>
#include <QDBusUnixFileDescriptor>
#include <QJsonObject>
#include <QObject>
#include <QStringList>

#include <functional>
#include <optional>

class MachineCertificateService;

class MachineKeyService final : public QObject, protected QDBusContext {
    Q_OBJECT
    Q_CLASSINFO("D-Bus Interface", "ru.medusa.sfera.MachineKeys1")

public:
    explicit MachineKeyService(MachineCertificateService &service);

public slots:
    QStringList GetBinding(const QString &certId);
    QByteArray Sign(const QString &certId, const QString &scheme, const QByteArray &data);

private:
    void dispatch(const QString &certId, std::optional<QString> scheme, const QByteArray &data);
    MachineCertificateService &m_service;
};

class MachineCertificateService final : public QObject, protected QDBusContext {
    Q_OBJECT
    Q_CLASSINFO("D-Bus Interface", "ru.medusa.sfera.MachineCertificates1")

public:
    using Audit = std::function<void(const QJsonObject &)>;

    MachineCertificateService(QDBusConnection bus, MachineCatalog catalog, Audit audit,
                              std::optional<uint> nitiUid = std::nullopt, SferaMachineKeys::Provider *keys = nullptr);
    bool registerObjects();

public slots:
    QStringList ListCertificates(const QString &after, uint limit);
    QByteArray GetCertificate(const QString &credentialId);
    QString ImportCertificate(const QDBusUnixFileDescriptor &certificate);
    void DeleteCertificate(const QString &credentialId);

private:
    friend class MachineKeyService;
    QDBusConnection m_bus;
    MachineCatalog m_catalog;
    Audit m_audit;
    const std::optional<uint> m_nitiUid;
    SferaMachineKeys::Provider *const m_keys;
    MachineKeyService m_keyService;
};
