#pragma once

class QDBusConnection;
class QString;
struct _GCancellable;

bool authorizeSfera(const QDBusConnection &bus, const QString &sender,
                    const char *action, bool interactive, _GCancellable *cancellable);
