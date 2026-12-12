#pragma once

#include <optional>

class QDBusConnection;
class QString;
struct _GCancellable;

namespace SferaAction {
inline constexpr auto Import = "ru.medusa.sfera.import";
inline constexpr auto Sign = "ru.medusa.sfera.sign";
inline constexpr auto Delete = "ru.medusa.sfera.delete";
}

struct Authorization {
    bool allowed = false;
    std::optional<unsigned int> uid;
};

Authorization authorizeSfera(const QDBusConnection &bus, const QString &sender,
                             const char *action, bool interactive, _GCancellable *cancellable);
