#pragma once

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QRegularExpression>
#include <sys/stat.h>

inline bool personalTestEnvironment()
{
    const auto root = qEnvironmentVariable("SFERA_PERSONAL_TEST_DIR");
    if (!QRegularExpression("\\A/tmp/sfera-personal-[a-zA-Z0-9_-]+\\z").match(root).hasMatch()
        || QFileInfo(root).canonicalFilePath() != root || QDir::currentPath() != root
        || qgetenv("QT_QPA_PLATFORM") != "offscreen")
        return false;
    const auto socket = root + "/session.sock";
    const auto address = "unix:path=" + socket;
    struct stat status {};
    return ::lstat(QFile::encodeName(socket).constData(), &status) == 0 && S_ISSOCK(status.st_mode)
        && qEnvironmentVariable("DBUS_SESSION_BUS_ADDRESS") == address
        && qEnvironmentVariable("DBUS_SYSTEM_BUS_ADDRESS") == address;
}
