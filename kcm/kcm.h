#pragma once

#include <KQuickConfigModule>
#include <KPluginFactory>

// Network & VPN and the plasmoid instantiate the same org.niti.qml client.
class KCMNetworkmanagement : public KQuickConfigModule
{
    Q_OBJECT
public:
    explicit KCMNetworkmanagement(QObject *parent, const KPluginMetaData &metaData);
};
