#include "auth.h"
#include "broker.h"

#include <QCoreApplication>
#include <QDBusMetaType>
#include <QDebug>

#include <sys/prctl.h>
#include <sys/resource.h>

int main(int argc, char **argv)
{
    const rlimit coreLimit{0, 0};
    if (::setrlimit(RLIMIT_CORE, &coreLimit) != 0 || ::prctl(PR_SET_DUMPABLE, 0L, 0L, 0L, 0L) != 0)
        return 1;

    QCoreApplication app(argc, argv);
    qDBusRegisterMetaType<QList<QByteArray>>();
    auto bus = QDBusConnection::sessionBus();
    if (!bus.isConnected()) {
        qCritical("Sfera: session bus unavailable");
        return 1;
    }

    Broker broker(bus, [bus](const QString &sender, Broker::Action action, bool interactive,
                             _GCancellable *cancellable) {
        return authorizeSfera(bus, sender, action == Broker::Action::Import ? "ru.medusa.sfera.import"
                                                                           : "ru.medusa.sfera.sign",
                              interactive, cancellable);
    });
    if (!bus.registerObject(QStringLiteral("/ru/medusa/sfera/Credentials1"), &broker, QDBusConnection::ExportAllSlots)
        || !bus.registerService(QStringLiteral("ru.medusa.sfera.Credentials1"))) {
        qCritical("Sfera: could not register the session service");
        return 1;
    }
    return app.exec();
}
