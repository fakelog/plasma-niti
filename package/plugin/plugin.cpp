#include "niticlient.h"

#include <QQmlEngine>
#include <QQmlExtensionPlugin>
#include <QtQml>

// QML module org.niti.qml exposes one object: `NitiClient`, the single place
// where the applet talks to org.niti.v1. The daemon payloads stay QVariantMap;
// daemon events invalidate cached snapshots.
class NitiPlugin : public QQmlExtensionPlugin
{
    Q_OBJECT
    Q_PLUGIN_METADATA(IID QQmlExtensionInterface_iid)

public:
    void registerTypes(const char *uri) override
    {
        qmlRegisterType<NitiClient>(uri, 1, 0, "NitiClient");
    }
};

// moc output is included here so the plugin metadata stays in this translation unit.
#include "moc_plugin.cpp"
