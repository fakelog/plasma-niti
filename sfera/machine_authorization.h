#pragma once

#include "auth.h"

#include <QDBusConnection>
#include <QDBusMessage>

#include <functional>

class QObject;

namespace SferaMachineAction {
inline constexpr auto Read = "ru.medusa.sfera.machine.read";
inline constexpr auto Import = "ru.medusa.sfera.machine.import";
inline constexpr auto Delete = "ru.medusa.sfera.machine.delete";
inline constexpr auto Binding = "ru.medusa.sfera.machine.binding";
inline constexpr auto Sign = "ru.medusa.sfera.machine.sign";
}

void authorizeMachineSfera(const QDBusConnection &bus, const QDBusMessage &call, const char *action,
                           QObject *context, std::function<void(Authorization)> done,
                           std::optional<uint32_t> nitiUid = std::nullopt);
