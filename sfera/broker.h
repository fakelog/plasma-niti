#pragma once

#include "auth.h"

#include <QByteArray>
#include <QDBusConnection>
#include <QDBusContext>
#include <QDBusUnixFileDescriptor>
#include <QObject>
#include <QVariantMap>

#include <functional>
#include <memory>

struct _GCancellable;

class Broker final : public QObject, protected QDBusContext {
    Q_OBJECT
    Q_CLASSINFO("D-Bus Interface", "ru.medusa.sfera.Credentials1")

public:
    enum class Action { Import, Sign, Delete };
    using Authorize = std::function<Authorization(const QString &sender, Action action, bool interactive,
                                                  _GCancellable *)>;

    Broker(QDBusConnection bus, Authorize authorize);
    ~Broker() override;

public slots:
    QVariantMap GetCapabilities() const;
    QString BeginImport(const QDBusUnixFileDescriptor &container);
    QDBusUnixFileDescriptor AuthorizeSecret(const QString &operation, const QString &purpose);
    QString FinishImport(const QString &operation);
    void Cancel(const QString &operation);
    QList<QByteArray> List();
    QByteArray Sign(const QString &credential, const QByteArray &data);
    void Delete(const QString &credential);

private:
    class State;
    std::unique_ptr<State> d;
};
