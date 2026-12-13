#pragma once

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QRegularExpression>
#include <QString>
#include <sys/stat.h>

// Only an explicitly supplied per-run directory and the system-bus address of
// the socket inside it are accepted; there is no ambient bus fallback.
inline QString privateAddress()
{
    const auto dir = qEnvironmentVariable("SFERA_MACHINE_TEST_DIR");
    const auto address = qEnvironmentVariable("DBUS_SYSTEM_BUS_ADDRESS");
    if (!QRegularExpression("\\A/tmp/[A-Za-z0-9._/-]+\\z").match(dir).hasMatch()
        || QDir::cleanPath(dir) != dir || QFileInfo(dir).canonicalFilePath() != dir)
        return {};
    const auto socket = dir + "/bus";
    const auto prefix = "unix:path=" + socket;
    const auto suffix = address.mid(prefix.size());
    struct stat status {};
    if (::lstat(QFile::encodeName(socket).constData(), &status) != 0 || !S_ISSOCK(status.st_mode)
        || !address.startsWith(prefix)
        || (!suffix.isEmpty()
            && !QRegularExpression("\\A,guid=[0-9a-fA-F]{32}\\z").match(suffix).hasMatch()))
        return {};
    return address;
}
