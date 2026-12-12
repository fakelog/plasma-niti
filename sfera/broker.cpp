#include <gio/gio.h>

#include "broker.h"
#include "store.h"

#include <QDBusConnectionInterface>
#include <QDBusMessage>
#include <QDBusServiceWatcher>
#include <QDeadlineTimer>
#include <QDebug>
#include <QHash>
#include <QThread>
#include <QTimer>
#include <QUuid>

#include <openssl/crypto.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <fcntl.h>
#include <optional>
#include <sys/stat.h>
#include <unistd.h>
#include <utility>

namespace {
constexpr qsizetype maxInput = 16 * 1024 * 1024;
constexpr size_t maxPassword = 4096;
constexpr int operationTimeout = 60'000;
constexpr qsizetype maxOperations = 16;
constexpr auto errors = "ru.medusa.sfera.Error.";

using Error = Store::Error;

const char *errorCode(Error error)
{
    switch (error) {
    case Error::InvalidContainer:
    case Error::InvalidPassword: return "InvalidInput";
    case Error::AlreadyExists: return "AlreadyExists";
    case Error::NotFound: return "NotFound";
    case Error::Unavailable: return "StorageUnavailable";
    case Error::UnsupportedKey: return "Unsupported";
    case Error::Failed: return "Failed";
    case Error::None: return nullptr;
    }
    return "Failed";
}

bool validCredential(const QString &credential)
{
    if (credential.size() != 71 || !credential.startsWith(u"sha256:"))
        return false;
    for (const auto c : QStringView(credential).sliced(7)) {
        if ((c < u'0' || c > u'9') && (c < u'a' || c > u'f'))
            return false;
    }
    return true;
}

bool validContainerFd(int fd)
{
    const auto flags = ::fcntl(fd, F_GETFL);
    struct stat status {};
    return flags >= 0 && !(flags & O_PATH) && (flags & O_ACCMODE) != O_WRONLY
        && ::fstat(fd, &status) == 0 && S_ISREG(status.st_mode)
        && status.st_size > 0 && status.st_size <= maxInput;
}

class Fd {
    int fd = -1;

public:
    Fd() = default;
    Fd(const Fd &) = delete;
    Fd &operator=(const Fd &) = delete;
    ~Fd() { reset(-1); }
    int get() const { return fd; }
    int take() { return std::exchange(fd, -1); }
    void reset(int value)
    {
        if (fd >= 0)
            ::close(fd);
        fd = value;
    }
};

class Password {
    std::array<char, maxPassword + 1> bytes;
    size_t size = 0;

public:
    ~Password() { OPENSSL_cleanse(bytes.data(), bytes.size()); }
    QByteArrayView view() const { return {bytes.data(), static_cast<qsizetype>(size)}; }
    bool read(int fd)
    {
        while (size < bytes.size()) {
            const auto count = ::read(fd, bytes.data() + size, bytes.size() - size);
            if (count < 0 && errno == EINTR)
                continue;
            if (count < 0)
                return false;
            if (count == 0)
                return (size == 0 || (bytes[size - 1] != '\n' && bytes[size - 1] != '\r'))
                    && g_utf8_validate(bytes.data(), static_cast<gssize>(size), nullptr);
            size += count;
        }
        return false;
    }
};

bool readContainer(int fd, QByteArray &container)
{
    if (!validContainerFd(fd))
        return false;
    std::array<char, 16 * 1024> chunk;
    for (;;) {
        const size_t room = maxInput + 1 - container.size();
        const auto count = ::pread(fd, chunk.data(), std::min(chunk.size(), room), container.size());
        if (count < 0 && errno == EINTR)
            continue;
        if (count < 0 || count > maxInput - container.size())
            return false;
        if (count == 0)
            return !container.isEmpty();
        container.append(chunk.data(), count);
    }
}

void audit(const char *action, const char *outcome)
{
    qInfo().noquote() << "Sfera" << action << (outcome ? outcome : "Success");
}

class Lane {
    QThread thread;
    QObject *runner = new QObject;
    bool busy = false;

public:
    Lane()
    {
        runner->moveToThread(&thread);
        QObject::connect(&thread, &QThread::finished, runner, &QObject::deleteLater);
        thread.start();
    }

    ~Lane()
    {
        thread.quit();
        thread.wait();
    }

    bool canStart() const { return !busy; }

    template<typename Work, typename Done>
    void start(QObject *owner, Work work, Done done)
    {
        busy = true;
        QMetaObject::invokeMethod(runner, [this, owner, work = std::move(work), done = std::move(done)]() mutable {
            auto result = work();
            QMetaObject::invokeMethod(owner, [this, done = std::move(done), result = std::move(result)]() mutable {
                busy = false;
                done(std::move(result));
            }, Qt::QueuedConnection);
        }, Qt::QueuedConnection);
    }
};
}

class Broker::State {
public:
    enum class Phase { Begun, Authorizing, Channel };
    struct Operation {
        QString owner;
        Fd file;
        Fd channel;
        Phase phase = Phase::Begun;
        QDeadlineTimer deadline;
        QTimer timer;
        std::optional<QDBusMessage> authCall;
        std::shared_ptr<GCancellable> authCancel;
    };

    Broker *broker;
    QDBusConnection bus;
    Authorize authorize;
    QDBusServiceWatcher watchers;
    QHash<QString, std::shared_ptr<Operation>> pending;
    Lane storeLane;
    Lane authLane;

    State(Broker *parent, QDBusConnection connection, Authorize check)
        : broker(parent), bus(std::move(connection)), authorize(std::move(check))
    {
        watchers.setConnection(bus);
        watchers.setWatchMode(QDBusServiceWatcher::WatchForUnregistration);
        QObject::connect(&watchers, &QDBusServiceWatcher::serviceUnregistered, broker,
                         [this](const QString &owner) {
            for (auto it = pending.cbegin(); it != pending.cend(); ++it) {
                if (it.value()->owner == owner) {
                    const QString id = it.key();
                    remove(id);
                    audit("import", "Disconnected");
                    return;
                }
            }
        });
    }

    void reply(const QDBusMessage &call, const QVariantList &args = {})
    {
        bus.send(call.createReply(args));
    }

    void fail(const QDBusMessage &call, const char *code)
    {
        bus.send(call.createErrorReply(QLatin1String(errors) + QLatin1String(code), QLatin1String(code)));
    }

    void remove(const QString &id)
    {
        const auto operation = pending.take(id);
        if (!operation)
            return;
        operation->timer.stop();
        watchers.removeWatchedService(operation->owner);
        if (operation->authCall) {
            g_cancellable_cancel(operation->authCancel.get());
            fail(*operation->authCall, "Cancelled");
        }
    }

    bool live(const QString &owner)
    {
        return bus.interface() && bus.interface()->isServiceRegistered(owner).value();
    }

    std::shared_ptr<Operation> lookup(const QString &id, const QDBusMessage &call)
    {
        const auto operation = pending.value(id);
        if (!operation || operation->owner != call.service())
            return {};
        if (operation->phase != Phase::Authorizing && operation->deadline.hasExpired()) {
            remove(id);
            audit("import", "Expired");
            return {};
        }
        return operation;
    }

    void arm(Operation &operation)
    {
        operation.deadline = QDeadlineTimer(operationTimeout, Qt::PreciseTimer);
        operation.timer.start(operationTimeout);
    }

    template<typename Done>
    void check(const QDBusMessage &call, Action action, std::shared_ptr<GCancellable> cancellable, Done done)
    {
        authLane.start(broker, [this, owner = call.service(), action,
                               interactive = call.isInteractiveAuthorizationAllowed(),
                               cancellable = std::move(cancellable)] {
            return authorize(owner, action, interactive, cancellable.get());
        }, [this, owner = call.service(), done = std::move(done)](bool allowed) {
            done(allowed && live(owner));
        });
    }
};

Broker::Broker(QDBusConnection bus, Authorize authorize)
    : d(std::make_unique<State>(this, std::move(bus), std::move(authorize)))
{
}

Broker::~Broker() = default;

QString Broker::BeginImport(const QDBusUnixFileDescriptor &container)
{
    const auto call = message();
    if (!validContainerFd(container.fileDescriptor())) {
        sendErrorReply(QLatin1String(errors) + QLatin1String("InvalidInput"), QStringLiteral("InvalidInput"));
        return {};
    }
    for (const auto &operation : d->pending) {
        if (operation->owner == call.service()) {
            sendErrorReply(QLatin1String(errors) + QLatin1String("Busy"), QStringLiteral("Busy"));
            return {};
        }
    }
    if (d->pending.size() >= maxOperations) {
        sendErrorReply(QLatin1String(errors) + QLatin1String("Busy"), QStringLiteral("Busy"));
        return {};
    }
    const auto operation = std::make_shared<State::Operation>();
    operation->file.reset(::fcntl(container.fileDescriptor(), F_DUPFD_CLOEXEC, 0));
    if (operation->file.get() < 0) {
        sendErrorReply(QLatin1String(errors) + QLatin1String("Failed"), QStringLiteral("Failed"));
        return {};
    }
    operation->owner = call.service();
    const auto id = QUuid::createUuid().toString(QUuid::WithoutBraces);
    operation->timer.setSingleShot(true);
    operation->timer.setTimerType(Qt::PreciseTimer);
    connect(&operation->timer, &QTimer::timeout, this, [this, id] {
        const auto current = d->pending.value(id);
        if (current && current->phase != State::Phase::Authorizing && current->deadline.hasExpired()) {
            d->remove(id);
            audit("import", "Expired");
        }
    }, Qt::QueuedConnection);
    d->pending.insert(id, operation);
    d->watchers.addWatchedService(operation->owner);
    if (!d->live(operation->owner)) {
        d->remove(id);
        sendErrorReply(QLatin1String(errors) + QLatin1String("NotFound"), QStringLiteral("NotFound"));
        return {};
    }
    d->arm(*operation);
    return id;
}

QDBusUnixFileDescriptor Broker::AuthorizeSecret(const QString &id, const QString &purpose)
{
    const auto call = message();
    setDelayedReply(true);
    const auto operation = d->lookup(id, call);
    if (!operation) {
        d->fail(call, "NotFound");
        return {};
    }
    if (operation->phase != State::Phase::Begun || purpose != QLatin1String("pkcs12_password")) {
        d->fail(call, "InvalidInput");
        return {};
    }
    if (!d->authLane.canStart()) {
        d->fail(call, "Busy");
        return {};
    }
    operation->phase = State::Phase::Authorizing;
    operation->timer.stop();
    operation->authCall = call;
    operation->authCancel = std::shared_ptr<GCancellable>(g_cancellable_new(), g_object_unref);
    d->check(call, Action::Import, operation->authCancel, [this, call, id](bool allowed) {
        const auto current = d->lookup(id, call);
        if (!current)
            return;
        current->authCall.reset();
        current->authCancel.reset();
        if (!allowed) {
            d->remove(id);
            audit("import", "Denied");
            d->fail(call, "Denied");
            return;
        }
        int pipe[2];
        if (::pipe2(pipe, O_CLOEXEC | O_NONBLOCK) < 0) {
            d->remove(id);
            audit("import", "Failed");
            d->fail(call, "Failed");
            return;
        }
        current->channel.reset(pipe[0]);
        QDBusUnixFileDescriptor writer;
        writer.giveFileDescriptor(pipe[1]);
        current->phase = State::Phase::Channel;
        d->arm(*current);
        d->reply(call, {QVariant::fromValue(writer)});
    });
    return {};
}

QString Broker::FinishImport(const QString &id)
{
    const auto call = message();
    setDelayedReply(true);
    const auto operation = d->lookup(id, call);
    if (!operation) {
        d->fail(call, "NotFound");
        return {};
    }
    if (operation->phase != State::Phase::Channel) {
        d->fail(call, "InvalidInput");
        return {};
    }
    if (!d->storeLane.canStart()) {
        d->fail(call, "Busy");
        return {};
    }

    auto password = std::make_shared<Password>();
    d->remove(id);
    if (!password->read(operation->channel.get())) {
        audit("import", "InvalidInput");
        d->fail(call, "InvalidInput");
        return {};
    }
    operation->channel.reset(-1);
    auto fileFd = std::make_shared<Fd>();
    fileFd->reset(operation->file.take());
    d->storeLane.start(this, [fileFd = std::move(fileFd), password = std::move(password)]() mutable {
        QString credential;
        QByteArray file;
        const auto error = readContainer(fileFd->get(), file)
            ? Store{}.import(file, password->view(), credential) : Error::InvalidContainer;
        password.reset();
        return std::make_pair(error, std::move(credential));
    }, [this, call](auto result) {
        const auto code = errorCode(result.first);
        audit("import", code);
        if (code)
            d->fail(call, code);
        else
            d->reply(call, {result.second});
    });
    return {};
}

void Broker::Cancel(const QString &id)
{
    const auto call = message();
    setDelayedReply(true);
    if (!d->lookup(id, call)) {
        d->fail(call, "NotFound");
        return;
    }
    d->remove(id);
    audit("import", "Cancelled");
    d->reply(call);
}

QList<QByteArray> Broker::List()
{
    const auto call = message();
    setDelayedReply(true);
    if (!d->storeLane.canStart()) {
        d->fail(call, "Busy");
        return {};
    }
    d->storeLane.start(this, [] {
        QList<QByteArray> certificates;
        const auto error = Store{}.list(certificates);
        return std::make_pair(error, std::move(certificates));
    }, [this, call](auto result) {
        if (const auto code = errorCode(result.first))
            d->fail(call, code);
        else
            d->reply(call, {QVariant::fromValue(result.second)});
    });
    return {};
}

QByteArray Broker::Sign(const QString &credential, const QByteArray &data)
{
    const auto call = message();
    setDelayedReply(true);
    if (!validCredential(credential) || data.size() > maxInput) {
        d->fail(call, "InvalidInput");
        return {};
    }
    if (!d->authLane.canStart() || !d->storeLane.canStart()) {
        d->fail(call, "Busy");
        return {};
    }
    d->check(call, Action::Sign, {}, [this, call, credential, data](bool allowed) {
        if (!allowed) {
            audit("sign", "Denied");
            d->fail(call, "Denied");
            return;
        }
        if (!d->storeLane.canStart()) {
            audit("sign", "Busy");
            d->fail(call, "Busy");
            return;
        }
        d->storeLane.start(this, [credential, data] {
            QByteArray signature;
            const auto error = Store{}.sign(credential, data, signature);
            return std::make_pair(error, std::move(signature));
        }, [this, call](auto result) {
            const auto code = errorCode(result.first);
            audit("sign", code);
            if (code)
                d->fail(call, code);
            else
                d->reply(call, {result.second});
        });
    });
    return {};
}

void Broker::Delete(const QString &credential)
{
    const auto call = message();
    setDelayedReply(true);
    if (!validCredential(credential)) {
        d->fail(call, "InvalidInput");
        return;
    }
    if (!d->authLane.canStart() || !d->storeLane.canStart()) {
        d->fail(call, "Busy");
        return;
    }
    d->check(call, Action::Delete, {}, [this, call, credential](bool allowed) {
        if (!allowed) {
            audit("delete", "Denied");
            d->fail(call, "Denied");
            return;
        }
        if (!d->storeLane.canStart()) {
            audit("delete", "Busy");
            d->fail(call, "Busy");
            return;
        }
        d->storeLane.start(this, [credential] {
            return Store{}.remove(credential);
        }, [this, call](auto error) {
            const auto code = errorCode(error);
            audit("delete", code);
            if (code)
                d->fail(call, code);
            else
                d->reply(call);
        });
    });
}
