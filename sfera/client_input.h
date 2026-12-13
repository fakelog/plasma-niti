#pragma once

#include <QCoreApplication>
#include <QDBusMessage>
#include <QFile>
#include <QRegularExpression>
#include <QString>
#include <fcntl.h>
#include <optional>
#include <sys/stat.h>
#include <unistd.h>
#include <utility>

namespace SferaUi {

inline constexpr qint64 MaxInput = 16 * 1024 * 1024;

inline QString text(const char *value)
{
    return QCoreApplication::translate("Sfera", value);
}

inline bool isCanonicalId(const QString &id)
{
    static const QRegularExpression pattern(QStringLiteral("\\Asha256:[0-9a-f]{64}\\z"));
    return pattern.match(id).hasMatch();
}

inline bool parseCredentialId(const QDBusMessage &reply, QString &id)
{
    if (reply.type() != QDBusMessage::ReplyMessage || reply.signature() != QStringLiteral("s"))
        return false;
    const QVariantList arguments = reply.arguments();
    if (arguments.size() != 1 || arguments.constFirst().metaType() != QMetaType::fromType<QString>())
        return false;
    const QString value = arguments.constFirst().toString();
    if (!isCanonicalId(value))
        return false;
    id = value;
    return true;
}

class Fd {
public:
    explicit Fd(int value) : value(value) {}
    ~Fd() { if (value >= 0) ::close(value); }
    Fd(const Fd &) = delete;
    Fd &operator=(const Fd &) = delete;
    Fd(Fd &&other) noexcept : value(std::exchange(other.value, -1)) {}
    int get() const { return value; }

private:
    int value;
};

inline std::optional<Fd> openInput(const QString &path, QString &error)
{
    Fd fd(::open(QFile::encodeName(path).constData(), O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOCTTY));
    struct stat st {};
    if (fd.get() < 0 || ::fstat(fd.get(), &st) != 0 || !S_ISREG(st.st_mode)) {
        error = text("Select a readable, regular local file.");
        return std::nullopt;
    }
    if (st.st_size > MaxInput) {
        error = text("Select a file no larger than 16 MiB.");
        return std::nullopt;
    }
    return fd;
}

} // namespace SferaUi
