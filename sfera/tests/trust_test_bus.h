#pragma once

#include <QDir>
#include <QFileInfo>
#include <QRegularExpression>

inline QString privateAddress()
{
    const auto dir = qEnvironmentVariable("SFERA_TRUST_TEST_DIR");
    const auto address = qEnvironmentVariable("DBUS_SESSION_BUS_ADDRESS");
    if (!QRegularExpression("\\A/tmp/[A-Za-z0-9._/-]+\\z").match(dir).hasMatch()
        || QDir::cleanPath(dir) != dir || QFileInfo(dir).canonicalFilePath() != dir)
        return {};
    const auto socket = dir + "/bus";
    const auto prefix = "unix:path=" + socket;
    const auto suffix = address.mid(prefix.size());
    if (QFileInfo(socket).isSymLink() || !address.startsWith(prefix)
        || (!suffix.isEmpty() && !QRegularExpression("\\A,guid=[0-9a-fA-F]{32}\\z").match(suffix).hasMatch()))
        return {};
    return address;
}
