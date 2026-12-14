#include "client_input.h"
#include "machine_panel.h"
#include "trust_client.h"

#include <KCModule>
#include <KPluginFactory>
#include <QAccessible>
#include <QByteArray>
#include <QCryptographicHash>
#include <QDateTime>
#include <QDBusArgument>
#include <QDBusConnection>
#include <QDBusError>
#include <QDBusMessage>
#include <QDBusPendingCallWatcher>
#include <QDBusPendingReply>
#include <QDBusServiceWatcher>
#include <QDBusUnixFileDescriptor>
#include <QDialog>
#include <QDialogButtonBox>
#include <QDir>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QInputMethodEvent>
#include <QKeyEvent>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QSslCertificate>
#include <QSslKey>
#include <QStringEncoder>
#include <QStringList>
#include <QTabWidget>
#include <QTableWidget>
#include <QTemporaryFile>
#include <QUuid>
#include <QVBoxLayout>
#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdio>
#include <fcntl.h>
#include <limits>
#include <optional>
#include "service_owner.h"
#include <pthread.h>
#include <signal.h>
#include <string.h>
#include <unistd.h>
#include <utility>

using SferaUi::text;

namespace {

using SferaUi::Fd;
using SferaUi::MaxInput;
using SferaUi::openInput;

constexpr auto Service = "ru.medusa.sfera.Credentials1";
constexpr auto ObjectPath = "/ru/medusa/sfera/Credentials1";
constexpr qsizetype MaxPassword = 4096;

void erase(QByteArray &bytes)
{
    if (!bytes.isEmpty())
        explicit_bzero(bytes.data(), bytes.size());
    bytes.clear();
}

class PasswordBuffer {
public:
    PasswordBuffer() = default;
    ~PasswordBuffer() { clear(); }
    PasswordBuffer(const PasswordBuffer &) = delete;
    PasswordBuffer &operator=(const PasswordBuffer &) = delete;

    QByteArrayView bytes() const { return {m_bytes.data(), m_size}; }

    bool append(QByteArrayView value)
    {
        if (value.size() > MaxPassword - m_size)
            return false;
        std::copy_n(value.data(), value.size(), m_bytes.data() + m_size);
        m_size += value.size();
        return true;
    }

    void backspace()
    {
        if (m_size == 0)
            return;
        const auto end = m_size;
        do {
            --m_size;
        } while (m_size > 0 && continuation(m_bytes[m_size]));
        explicit_bzero(m_bytes.data() + m_size, end - m_size);
    }

    qsizetype characters() const
    {
        return std::count_if(m_bytes.data(), m_bytes.data() + m_size,
                             [](char byte) { return !continuation(byte); });
    }

    void clear()
    {
        explicit_bzero(m_bytes.data(), m_bytes.size());
        m_size = 0;
    }

private:
    static bool continuation(unsigned char byte) { return (byte & 0xc0) == 0x80; }

    std::array<char, MaxPassword> m_bytes{};
    qsizetype m_size = 0;
};

class PasswordEntry : public QLineEdit {
public:
    PasswordEntry(PasswordBuffer &password, QLabel &error, QWidget *parent)
        : QLineEdit(parent), m_password(password), m_error(error)
    {
        // The line editor receives only mask characters, never the password or its undo history.
        setAccessibleName(::text("Container password"));
        setReadOnly(true);
        setAcceptDrops(false);
        setContextMenuPolicy(Qt::NoContextMenu);
        setInputMethodHints(Qt::ImhHiddenText | Qt::ImhSensitiveData | Qt::ImhNoPredictiveText |
                            Qt::ImhNoAutoUppercase);
        setAttribute(Qt::WA_InputMethodEnabled);
    }

protected:
    QVariant inputMethodQuery(Qt::InputMethodQuery query) const override
    {
        switch (query) {
        case Qt::ImEnabled: return true;
        case Qt::ImReadOnly: return false;
        case Qt::ImCursorPosition:
        case Qt::ImAnchorPosition:
        case Qt::ImAbsolutePosition: return 0;
        case Qt::ImSurroundingText:
        case Qt::ImTextBeforeCursor:
        case Qt::ImTextAfterCursor:
        case Qt::ImCurrentSelection: return QString();
        default: return QLineEdit::inputMethodQuery(query);
        }
    }

    void inputMethodEvent(QInputMethodEvent *event) override
    {
        const auto &commit = event->commitString();
        if (!commit.isEmpty()) {
            if (event->replacementStart() != 0 || event->replacementLength() != 0)
                m_error.setText(::text("Input methods can append text but cannot replace earlier password characters."));
            else
                appendText(commit);
        }
        event->accept();
    }

    void keyPressEvent(QKeyEvent *event) override
    {
        const auto modifiers = event->modifiers();
        if (event->key() == Qt::Key_Backspace) {
            m_password.backspace();
        } else if (event->key() == Qt::Key_U && modifiers == Qt::ControlModifier) {
            m_password.clear();
        } else if (modifiers.testFlag(Qt::MetaModifier) ||
                   (modifiers.testFlag(Qt::ControlModifier) && !modifiers.testFlag(Qt::AltModifier))) {
            event->accept();
            return;
        } else {
            const auto typed = event->text();
            if (typed.isEmpty() || hasControls(typed)) {
                event->ignore();
                return;
            }
            appendText(typed);
            event->accept();
            return;
        }
        updateMask();
        event->accept();
    }

private:
    static bool hasControls(QStringView input)
    {
        return std::any_of(input.cbegin(), input.cend(),
                           [](QChar c) { return c.category() == QChar::Other_Control; });
    }

    void appendText(QStringView input)
    {
        if (input.size() > MaxPassword || hasControls(input)) {
            m_error.setText(::text("Enter at most 4096 UTF-8 bytes, without control characters."));
            return;
        }
        QStringEncoder encoder(QStringConverter::Utf8, QStringConverter::Flag::Stateless);
        QByteArray utf8(encoder.requiredSpace(input.size()), Qt::Uninitialized);
        auto *begin = utf8.data();
        const auto end = encoder.appendToBuffer(begin, input);
        const bool accepted = !encoder.hasError() && m_password.append({begin, end - begin});
        erase(utf8);
        if (!accepted) {
            m_error.setText(::text("Enter valid Unicode text of at most 4096 UTF-8 bytes."));
            return;
        }
        updateMask();
    }

    void updateMask()
    {
        setText(QString(m_password.characters(), QChar(0x2022)));
        m_error.clear();
    }

    PasswordBuffer &m_password;
    QLabel &m_error;
};

QString publish(const QString &path, const QByteArray &bytes)
{
    const QFileInfo target(path);
    QTemporaryFile file(target.absoluteDir().filePath(QStringLiteral(".sfera-XXXXXX")));
    if (!file.open() || file.write(bytes) != bytes.size() || !file.flush() ||
        ::fsync(file.handle()) != 0) {
        return text("Could not write the output in that folder.");
    }
    const QByteArray temporary = QFile::encodeName(file.fileName());
    const QByteArray destination = QFile::encodeName(target.absoluteFilePath());
    if (!temporary.isEmpty() &&
        ::renameat2(AT_FDCWD, temporary.constData(), AT_FDCWD, destination.constData(), RENAME_NOREPLACE) == 0) {
        file.setAutoRemove(false);
        return {};
    }
    if (!temporary.isEmpty() && errno == EEXIST)
        return text("That name is already in use. No existing file was changed.");
    return text("Could not publish the output in that folder.");
}

bool writePassword(int fd, QByteArrayView password)
{
    if (fd < 0)
        return false;
    const int flags = ::fcntl(fd, F_GETFL);
    if (flags < 0 || ::fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0)
        return false;
    if (password.isEmpty())
        return true;

    sigset_t sigpipe, previousMask;
    ::sigemptyset(&sigpipe);
    ::sigaddset(&sigpipe, SIGPIPE);
    if (::pthread_sigmask(SIG_BLOCK, &sigpipe, &previousMask) != 0)
        return false;

    bool complete = false;
    sigset_t pending;
    if (::sigpending(&pending) == 0) {
        qsizetype offset = 0;
        while (offset < password.size()) {
            const ssize_t count = ::write(fd, password.constData() + offset, password.size() - offset);
            if (count > 0) {
                offset += count;
            } else if (count == 0) {
                break;
            } else if (errno != EINTR) {
                // A broken pipe queues SIGPIPE on this thread; leave any host-pending signal alone.
                if (errno == EPIPE && ::sigismember(&pending, SIGPIPE) == 0) {
                    const timespec noWait{};
                    while (::sigtimedwait(&sigpipe, nullptr, &noWait) < 0 && errno == EINTR) {
                    }
                }
                break;
            }
        }
        complete = offset == password.size();
    }
    return ::pthread_sigmask(SIG_SETMASK, &previousMask, nullptr) == 0 && complete;
}

bool nameHasNoOwner(const QDBusError &error)
{
    return error.name() == QStringLiteral("org.freedesktop.DBus.Error.NameHasNoOwner");
}

bool serviceAbsent(const QDBusError &error)
{
    return error.type() == QDBusError::ServiceUnknown || nameHasNoOwner(error);
}

QString deleteUnsupportedMessage()
{
    return text("This version of the Sfera certificate service does not support deletion.");
}

QString brokerError(const QDBusError &error)
{
    const auto name = error.name();
    if (serviceAbsent(error))
        return text("The Sfera certificate service is unavailable.");
    if (name == QStringLiteral("org.freedesktop.DBus.Error.AuthFailed"))
        return text("Authorization was denied or cancelled.");
    switch (error.type()) {
    case QDBusError::Disconnected:
    case QDBusError::NoServer:
        return text("The desktop session bus is unavailable.");
    case QDBusError::NoReply:
    case QDBusError::Timeout:
    case QDBusError::TimedOut:
        return text("The Sfera certificate service did not reply.");
    case QDBusError::AccessDenied:
        return text("Authorization was denied or cancelled.");
    case QDBusError::UnknownInterface:
    case QDBusError::UnknownMethod:
    case QDBusError::UnknownObject:
    case QDBusError::InvalidSignature:
        return text("The service did not provide the Sfera v1 interface.");
    default:
        break;
    }
    constexpr auto prefix = "ru.medusa.sfera.Error.";
    if (!name.startsWith(QLatin1StringView(prefix)))
        return text("Could not complete the request to the Sfera certificate service.");
    const auto code = QStringView(name).sliced(sizeof("ru.medusa.sfera.Error.") - 1);
    if (code == u"Denied" || code == u"AccessDenied" || code == u"NotAuthorized")
        return text("Authorization was denied or cancelled.");
    if (code == u"Unavailable" || code == u"StorageUnavailable")
        return text("The protected personal credential store is unavailable.");
    if (code == u"Conflict" || code == u"AlreadyExists")
        return text("This certificate is already present. Its key was not replaced.");
    if (code == u"NotFound")
        return text("The certificate or import operation no longer exists. Refresh the certificate list.");
    if (code == u"Unsupported")
        return text("The certificate key does not support this operation.");
    if (code == u"InvalidInput" || code == u"InvalidRequest")
        return text("Sfera rejected the input. For import, check the PKCS#12 file and password.");
    return text("The Sfera certificate service could not complete the operation.");
}

QString credentialId(const QByteArray &der)
{
    return QStringLiteral("sha256:") +
        QString::fromLatin1(QCryptographicHash::hash(der, QCryptographicHash::Sha256).toHex());
}

QString displayDate(const QDateTime &date)
{
    return date.isValid() ? date.toUTC().toString(Qt::ISODate) : text("Unknown");
}

QString signatureFormat(QSsl::KeyAlgorithm key)
{
    if (key == QSsl::Rsa)
        return text("SHA-256 with RSA PKCS#1 v1.5");
    if (key == QSsl::Ec)
        return text("SHA-256 with ECDSA (DER encoded)");
    return {};
}

class Panel : public QWidget {
public:
    explicit Panel(QWidget *parent)
        : QWidget(parent)
        , m_bus(QDBusConnection::sessionBus())
    {
        auto *layout = new QVBoxLayout(this);
        auto *heading = new QLabel(text("Personal certificates"), this);
        auto headingFont = heading->font();
        headingFont.setPointSizeF(headingFont.pointSizeF() * 1.4);
        headingFont.setBold(true);
        heading->setFont(headingFont);
        auto *title = new QHBoxLayout;
        title->addWidget(heading, 1);
        m_compare = new QPushButton(text("&Compare Fingerprint…"), this);
        title->addWidget(m_compare);
        layout->addLayout(title);
        auto *description = new QLabel(
            text("Personal certificates do not change system trust. "
                 "Certificate export saves only the public certificate."), this);
        description->setWordWrap(true);
        layout->addWidget(description);

        auto *actions = new QHBoxLayout;
        m_import = new QPushButton(text("&Import PKCS#12…"), this);
        m_refresh = new QPushButton(text("&Refresh"), this);
        m_sign = new QPushButton(text("&Sign File…"), this);
        m_export = new QPushButton(text("&Export Certificate…"), this);
        m_delete = new QPushButton(text("&Delete Certificate…"), this);
        actions->addWidget(m_import);
        actions->addWidget(m_refresh);
        actions->addStretch();
        actions->addWidget(m_sign);
        actions->addWidget(m_export);
        actions->addWidget(m_delete);
        layout->addLayout(actions);

        m_table = new QTableWidget(0, 3, this);
        m_table->setAccessibleName(text("Personal certificates"));
        m_table->setHorizontalHeaderLabels({text("Subject"), text("Issuer"), text("Expires (UTC)")});
        m_table->horizontalHeader()->setSectionResizeMode(QHeaderView::Stretch);
        m_table->verticalHeader()->hide();
        m_table->setSelectionBehavior(QAbstractItemView::SelectRows);
        m_table->setSelectionMode(QAbstractItemView::SingleSelection);
        m_table->setEditTriggers(QAbstractItemView::NoEditTriggers);
        m_table->setAlternatingRowColors(true);
        layout->addWidget(m_table, 3);

        m_details = new QPlainTextEdit(this);
        m_details->setAccessibleName(text("Selected certificate details"));
        m_details->setReadOnly(true);
        m_details->setPlaceholderText(text("Select a certificate to see its details."));
        layout->addWidget(m_details, 2);

        auto *statusRow = new QHBoxLayout;
        m_status = new QLabel(this);
        m_status->setTextFormat(Qt::PlainText);
        m_status->setWordWrap(true);
        statusRow->addWidget(m_status, 1);
        m_cancel = new QPushButton(text("&Cancel Import"), this);
        statusRow->addWidget(m_cancel);
        layout->addLayout(statusRow);

        connect(m_compare, &QPushButton::clicked, this, [this] { compareFingerprint(); });
        connect(m_import, &QPushButton::clicked, this, [this] { startImport(); });
        connect(m_refresh, &QPushButton::clicked, this, [this] { refresh(); });
        connect(m_sign, &QPushButton::clicked, this, [this] { signFile(); });
        connect(m_export, &QPushButton::clicked, this, [this] { exportCertificate(); });
        connect(m_delete, &QPushButton::clicked, this, [this] { confirmDelete(); });
        connect(m_cancel, &QPushButton::clicked, this, [this] {
            if (m_pendingDelete)
                stopWaitingForDelete();
            else if (m_pendingSign)
                stopWaitingForSign();
            else
                cancelImport(text("Import cancelled."));
        });
        connect(m_table, &QTableWidget::itemSelectionChanged, this, [this] {
            showDetails();
            updateActions();
        });

        auto *ownerWatcher = new QDBusServiceWatcher(QString::fromLatin1(Service), m_bus,
            QDBusServiceWatcher::WatchForOwnerChange, this);
        connect(ownerWatcher, &QDBusServiceWatcher::serviceOwnerChanged, this,
            [this](const QString &, const QString &, const QString &newOwner) {
                serviceChanged(newOwner);
            });

        const bool canPassFd = m_bus.connectionCapabilities().testFlag(QDBusConnection::UnixFileDescriptorPassing);
        if (!canPassFd)
            m_import->setToolTip(text("Import requires file descriptor passing on the session bus."));
        refresh();
    }

    ~Panel() override
    {
        for (auto *watcher : findChildren<QDBusPendingCallWatcher *>(Qt::FindDirectChildrenOnly))
            watcher->disconnect(this);
        for (auto *dialog : findChildren<QDialog *>(Qt::FindDirectChildrenOnly)) {
            dialog->disconnect(this);
            delete dialog;
        }
        closeImport();
    }

private:
    struct Certificate {
        QString id;
        QSslCertificate certificate;
    };

    enum class Phase { Idle, ResolvingOwner, AwaitingPassword, Beginning, Authorizing, PasswordSent, Cancelling, Finishing };
    enum class ReplyMode { Default, Interactive };

    QDBusPendingCallWatcher *request(const QDBusConnection &bus, const QString &destination,
                                     const QString &method, const QVariantList &args, ReplyMode mode)
    {
        auto message = QDBusMessage::createMethodCall(destination, ObjectPath, Service, method);
        message.setArguments(args);
        const bool interactive = mode != ReplyMode::Default;
        message.setInteractiveAuthorizationAllowed(interactive);
        if (destination.startsWith(u':'))
            message.setAutoStartService(false);
        // The broker bounds interactive authorization separately from the 60s password window.
        return new QDBusPendingCallWatcher(
            bus.asyncCall(message, interactive ? std::numeric_limits<int>::max() : -1), this);
    }

    template<typename Done>
    void checkOwner(const QDBusConnection &bus, Done done)
    {
        setStatus(text("Checking the Sfera certificate service…"), true);
        SferaUi::resolveOwner(this, bus, QString::fromLatin1(Service), false,
            [this, generation = m_generation, done = std::move(done)](const QString &owner) {
                if (generation != m_generation)
                    return;
                if (owner.isEmpty() || owner != m_owner) {
                    serviceChanged({});
                    return;
                }
                done();
            });
    }

    template<typename T, typename Done>
    void await(QDBusPendingCallWatcher *watcher, Done done)
    {
        connect(watcher, &QDBusPendingCallWatcher::finished, this,
                [this, generation = m_generation, watcher, done = std::move(done)] {
            watcher->deleteLater();
            if (generation == m_generation)
                done(QDBusPendingReply<T>(*watcher));
        });
    }

    template<typename T, typename Done>
    void call(const QDBusConnection &bus, const QString &destination, const QString &method,
              const QVariantList &args, Done done, ReplyMode mode = ReplyMode::Default)
    {
        await<T>(request(bus, destination, method, args, mode), std::move(done));
    }

    const Certificate *selection() const
    {
        const int row = m_table->currentRow();
        const auto *item = row >= 0 ? m_table->item(row, 0) : nullptr;
        if (row >= m_certificates.size() || !item || !item->isSelected())
            return nullptr;
        return &m_certificates[row];
    }

    bool supports(QLatin1StringView operation) const
    {
        return !m_owner.isEmpty() && m_bus.isConnected() && m_implemented.contains(operation);
    }

    void updateActions()
    {
        const auto *selected = selection();
        m_compare->setEnabled(!m_busy);
        m_refresh->setEnabled(!m_busy);
        m_import->setEnabled(!m_busy && supports(QLatin1StringView("import-pkcs12")) &&
                             m_bus.connectionCapabilities().testFlag(QDBusConnection::UnixFileDescriptorPassing));
        m_sign->setEnabled(!m_busy && supports(QLatin1StringView("sign")) && selected &&
                           !signatureFormat(selected->certificate.publicKey().algorithm()).isEmpty());
        m_export->setEnabled(!m_busy && selected);
        m_delete->setEnabled(!m_busy && supports(QLatin1StringView("delete")) &&
                             m_owner != m_noDeleteOwner && selected);
        m_table->setEnabled(!m_busy);
        const bool waiting = m_pendingSign || m_pendingDelete;
        m_cancel->setText(waiting ? text("Stop &Waiting") : text("&Cancel Import"));
        m_cancel->setVisible(waiting || m_phase == Phase::ResolvingOwner || m_phase == Phase::Beginning ||
                             m_phase == Phase::Authorizing || m_phase == Phase::PasswordSent);
    }

    void setStatus(const QString &status, bool busy = false)
    {
        m_busy = busy;
        m_status->setText(m_outcomeUnknown
            ? text("The outcome of an earlier personal certificate change is unknown. "
                   "Use Refresh to check the current list.\n%1").arg(status)
            : status);
        updateActions();
    }

    QString name(const QString &displayName)
    {
        return displayName.isEmpty() ? text("(No display name)") : displayName;
    }

    void showDetails()
    {
        const auto *selected = selection();
        if (!selected) {
            m_details->clear();
            return;
        }
        const auto &cert = selected->certificate;
        const auto format = supports(QLatin1StringView("sign"))
            ? signatureFormat(cert.publicKey().algorithm()) : text("Signing is unavailable");
        m_details->setPlainText(
            text("Subject: %1\nIssuer: %2\nSerial number: %3\nValid from: %4\nValid until: %5\n"
                 "Certificate ID: %6\nSigning format: %7\nCertificate trust is not evaluated.")
                .arg(name(cert.subjectDisplayName()), name(cert.issuerDisplayName()),
                     QString::fromLatin1(cert.serialNumber()), displayDate(cert.effectiveDate()),
                     displayDate(cert.expiryDate()), selected->id,
                     format.isEmpty() ? text("Unsupported public key type") : format));
    }

    void clearSnapshot()
    {
        ++m_generation;
        m_owner.clear();
        m_implemented.clear();
        m_table->setRowCount(0);
        m_certificates.clear();
        m_details->clear();
    }

    void serviceChanged(const QString &newOwner)
    {
        m_outcomeUnknown |= m_pendingDelete != nullptr || m_phase == Phase::Finishing;
        clearSnapshot();
        m_pendingSign = nullptr;
        m_pendingDelete = nullptr;
        closeImport();
        for (auto *watcher : findChildren<QDBusPendingCallWatcher *>(Qt::FindDirectChildrenOnly))
            watcher->deleteLater();
        for (auto *dialog : findChildren<QDialog *>(Qt::FindDirectChildrenOnly))
            dialog->reject();
        const auto message = text("The Sfera certificate service changed. %1");
        if (newOwner.isEmpty())
            setStatus(message.arg(text("Refresh to check availability.")));
        else
            refresh({}, message);
    }

    static bool validCapabilities(const QVariantMap &fields)
    {
        const auto provider = fields.value(QStringLiteral("provider_id"));
        const auto scope = fields.value(QStringLiteral("store_scope"));
        const auto exports = fields.value(QStringLiteral("broker_exports_private_keys"));
        const auto guaranteed = fields.value(QStringLiteral("non_extractable_guaranteed"));
        return provider.metaType() == QMetaType::fromType<QString>() && !provider.toString().trimmed().isEmpty()
            && scope.metaType() == QMetaType::fromType<QString>() && scope.toString() == QStringLiteral("user")
            && fields.value(QStringLiteral("implemented")).metaType() == QMetaType::fromType<QStringList>()
            && exports.metaType() == QMetaType::fromType<bool>() && !exports.toBool()
            && guaranteed.metaType() == QMetaType::fromType<bool>()
            && (provider.toString() != QStringLiteral("secret-service") || !guaranteed.toBool());
    }

    void refresh(QString preferredId = {}, const QString &statusFormat = {})
    {
        if (preferredId.isEmpty()) {
            if (const auto *selected = selection())
                preferredId = selected->id;
        }
        clearSnapshot();
        const auto status = [this, statusFormat](const QString &message, bool busy = false) {
            setStatus(statusFormat.isEmpty() ? message : statusFormat.arg(message), busy);
        };
        if (!m_bus.isConnected()) {
            status(text("The desktop session bus is unavailable."));
            return;
        }
        status(text("Checking personal certificate capabilities…"), true);
        SferaUi::resolveOwner(this, m_bus, QString::fromLatin1(Service), true,
            [this, generation = m_generation, preferredId, status, reconcile = statusFormat.isEmpty()](const QString &owner) {
                if (generation != m_generation)
                    return;
                if (owner.isEmpty()) {
                    status(text("The Sfera certificate service is unavailable."));
                    return;
                }
                discover(owner, preferredId, status, reconcile);
            });
    }

    template<typename Status>
    void discover(const QString &owner, const QString &preferredId, Status status, bool reconcile)
    {
        call<QVariantMap>(m_bus, owner, QStringLiteral("GetCapabilities"), {},
            [this, owner, preferredId, status, reconcile](const auto &reply) {
                const auto message = reply.reply();
                const bool legacy = reply.isError() &&
                    reply.error().name() == QStringLiteral("org.freedesktop.DBus.Error.UnknownMethod");
                if (reply.isError() && !legacy) {
                    status(brokerError(reply.error()));
                    return;
                }
                if ((!message.service().isEmpty() && message.service() != owner) ||
                    (!legacy && (message.signature() != QStringLiteral("a{sv}") || !validCapabilities(reply.value())))) {
                    status(text("The Sfera certificate service returned invalid capabilities."));
                    return;
                }
                m_owner = owner;
                m_implemented = legacy
                    ? QStringList{QStringLiteral("list"), QStringLiteral("import-pkcs12"),
                                  QStringLiteral("sign"), QStringLiteral("delete")}
                    : reply.value().value(QStringLiteral("implemented")).toStringList();
                if (!supports(QLatin1StringView("list"))) {
                    status(text("Listing personal certificates is unavailable."));
                    return;
                }
                status(text("Loading personal certificates…"), true);
                loadCertificates(preferredId, status, reconcile);
            });
    }

    template<typename Status>
    void loadCertificates(const QString &preferredId, Status status, bool reconcile)
    {
        auto *watcher = request(m_bus, m_owner, QStringLiteral("List"), {}, ReplyMode::Default);
        connect(watcher, &QDBusPendingCallWatcher::finished, this,
            [this, generation = m_generation, watcher, preferredId, status, reconcile] {
                const auto reply = watcher->reply();
                watcher->deleteLater();
                if (generation != m_generation)
                    return;
                if (reply.type() == QDBusMessage::ErrorMessage) {
                    const QDBusError error(reply);
                    if (serviceAbsent(error))
                        clearSnapshot();
                    status(brokerError(error));
                    return;
                }
                const auto args = reply.arguments();
                if (reply.type() != QDBusMessage::ReplyMessage || reply.signature() != QStringLiteral("aay") ||
                    args.size() != 1 || args.constFirst().metaType() != QMetaType::fromType<QDBusArgument>()) {
                    status(brokerError(QDBusError(QDBusError::InvalidSignature, {})));
                    return;
                }
                const auto certificates = qdbus_cast<QList<QByteArray>>(args.constFirst().value<QDBusArgument>());
                int unreadable = 0;
                for (const auto &der : certificates) {
                    const QSslCertificate cert(der, QSsl::Der);
                    if (cert.isNull()) {
                        ++unreadable;
                        continue;
                    }
                    const int row = m_table->rowCount();
                    const auto id = credentialId(der);
                    m_certificates.append({id, cert});
                    m_table->insertRow(row);
                    m_table->setItem(row, 0, new QTableWidgetItem(name(cert.subjectDisplayName())));
                    m_table->setItem(row, 1, new QTableWidgetItem(name(cert.issuerDisplayName())));
                    m_table->setItem(row, 2, new QTableWidgetItem(displayDate(cert.expiryDate())));
                    if (id == preferredId)
                        m_table->selectRow(row);
                }
                if (reconcile && unreadable == 0)
                    m_outcomeUnknown = false;
                if (unreadable != 0)
                    status(text("Some certificate records could not be read."));
                else if (certificates.isEmpty())
                    status(text("No personal certificates."));
                else
                    status(text("Select a personal certificate to see its details."));
            });
    }

    template<typename Done>
    void openDialog(QDialog *dialog, Done done)
    {
        connect(dialog, &QDialog::finished, this,
                [this, generation = m_generation, dialog, done = std::move(done)](int result) {
            dialog->deleteLater();
            if (generation == m_generation)
                done(result);
        });
        dialog->open();
    }

    template<typename Done>
    void chooseFile(QFileDialog::AcceptMode mode, const QString &title, const QString &path,
                    const QString &filter, Done done)
    {
        auto *dialog = new QFileDialog(this);
        dialog->setOption(QFileDialog::DontUseNativeDialog);
        dialog->setAcceptMode(mode);
        if (mode == QFileDialog::AcceptSave)
            dialog->setOption(QFileDialog::DontConfirmOverwrite);
        dialog->setFileMode(mode == QFileDialog::AcceptSave ? QFileDialog::AnyFile : QFileDialog::ExistingFile);
        dialog->setWindowTitle(title);
        if (!filter.isEmpty())
            dialog->setNameFilter(filter);
        if (!path.isEmpty())
            dialog->selectFile(path);
        openDialog(dialog, [dialog, done = std::move(done)](int result) {
            done(result == QDialog::Accepted ? dialog->selectedFiles().value(0) : QString{});
        });
    }

    void compareFingerprint()
    {
        auto *dialog = new QDialog(this);
        dialog->setWindowTitle(text("Compare Certificate Fingerprints"));
        auto *layout = new QVBoxLayout(dialog);
        auto *guide = new QLabel(text("Keep the previous certificate. If you have the original PKCS#12 "
                                      "file, import it in Sfera and select the certificate to compare. "
                                      "Without the file, contact the issuer about a replacement. "
                                      "Existing profiles are not updated automatically."), dialog);
        guide->setWordWrap(true);
        layout->addWidget(guide);
        if (const auto *selected = selection()) {
            auto *label = new QLabel(text("Previous certificate’s SHA-256 fingerprint:"), dialog);
            auto *entry = new QLineEdit(dialog);
            label->setBuddy(entry);
            entry->setPlaceholderText(text("64 lowercase hex digits, optionally prefixed with sha256:"));
            auto *result = new QLabel(dialog);
            result->setWordWrap(true);
            layout->addWidget(label);
            layout->addWidget(entry);
            layout->addWidget(result);
            connect(entry, &QLineEdit::textChanged, dialog, [id = selected->id, result](const QString &value) {
                const auto candidate = value.startsWith(u"sha256:") ? value : QStringLiteral("sha256:") + value;
                if (value.isEmpty())
                    result->clear();
                else if (!SferaUi::isCanonicalId(candidate))
                    result->setText(text("Invalid SHA-256 fingerprint. Enter 64 lowercase hex digits."));
                else if (candidate != id)
                    result->setText(text("The fingerprints differ. Keep the previous certificate and check your selection."));
                else
                    result->setText(text("The public certificates match. This does not verify the private key."));
            });
        }
        auto *buttons = new QDialogButtonBox(QDialogButtonBox::Close, dialog);
        connect(buttons, &QDialogButtonBox::rejected, dialog, &QDialog::reject);
        layout->addWidget(buttons);
        dialog->setAttribute(Qt::WA_DeleteOnClose);
        dialog->open();
    }

    void promptPassword(const QDBusUnixFileDescriptor &container)
    {
        m_phase = Phase::AwaitingPassword;
        setStatus(text("Waiting for the container password…"), true);
        auto *dialog = new QDialog(this);
        dialog->setWindowTitle(text("PKCS#12 Password"));
        auto *layout = new QVBoxLayout(dialog);
        auto *label = new QLabel(text("Type the container password, or leave it blank if there is no password. "
                                     "Only committed input is entered; paste is disabled."), dialog);
        label->setWordWrap(true);
        layout->addWidget(label);
        auto *error = new QLabel(dialog);
        auto *entry = new PasswordEntry(m_password, *error, dialog);
        label->setBuddy(entry);
        layout->addWidget(entry);
        error->setWordWrap(true);
        layout->addWidget(error);
        auto *buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, dialog);
        buttons->button(QDialogButtonBox::Ok)->setText(text("Continue"));
        layout->addWidget(buttons);
        connect(buttons, &QDialogButtonBox::rejected, dialog, &QDialog::reject);
        connect(buttons, &QDialogButtonBox::accepted, dialog, [dialog, entry, error] {
            if (!error->text().isEmpty())
                entry->setFocus();
            else
                dialog->accept();
        });
        entry->setFocus();
        openDialog(dialog, [this, container](int result) {
            if (result == QDialog::Accepted) {
                m_phase = Phase::ResolvingOwner;
                checkOwner(*m_importBus, [this, container] { beginImport(container); });
            } else {
                endImport(text("Import cancelled."));
            }
        });
    }

    void startImport()
    {
        if (!m_import->isEnabled())
            return;
        chooseFile(QFileDialog::AcceptOpen, text("Import PKCS#12"), {}, text("PKCS#12 files (*.p12 *.pfx)"),
                   [this](const QString &path) { importFile(path); });
    }

    void importFile(const QString &path)
    {
        if (path.isEmpty())
            return;
        QString error;
        QDBusUnixFileDescriptor container;
        {
            auto input = openInput(path, error);
            if (!input) {
                setStatus(error);
                return;
            }
            container.setFileDescriptor(input->get());
        }
        if (!container.isValid()) {
            setStatus(text("Could not prepare the PKCS#12 file for the service."));
            return;
        }
        // A distinct sender lets the broker discard this import even if its operation ID never arrives.
        m_importBus.emplace(QDBusConnection::connectToBus(QDBusConnection::SessionBus, m_importConnectionName));
        if (!m_importBus->isConnected() ||
            !m_importBus->connectionCapabilities().testFlag(QDBusConnection::UnixFileDescriptorPassing)) {
            endImport(text("A session bus connection with file descriptor passing is required to import."));
            return;
        }
        promptPassword(container);
    }

    void beginImport(const QDBusUnixFileDescriptor &container)
    {
        m_phase = Phase::Beginning;
        setStatus(text("Starting import…"), true);
        call<QString>(*m_importBus, m_owner, QStringLiteral("BeginImport"),
                      {QVariant::fromValue(container)}, [this](const auto &reply) {
            if (reply.isError()) {
                endImport(m_phase == Phase::Cancelling ? m_cancelStatus : brokerError(reply.error()));
                return;
            }
            m_operation = reply.value();
            if (m_operation.isEmpty()) {
                endImport(text("The service did not return a valid import operation."));
                return;
            }
            if (m_phase == Phase::Cancelling) {
                sendCancel();
                return;
            }
            authorize();
        });
    }

    void authorize()
    {
        m_phase = Phase::Authorizing;
        setStatus(text("Waiting for import authorization…"), true);
        auto *watcher = request(*m_importBus, m_owner, QStringLiteral("AuthorizeSecret"),
                                {m_operation, QStringLiteral("pkcs12_password")}, ReplyMode::Interactive);
        const auto generation = m_generation;
        connect(watcher, &QDBusPendingCallWatcher::finished, this, [this, watcher, generation] {
            watcher->deleteLater();
            if (generation != m_generation || m_phase != Phase::Authorizing)
                return;
            const QDBusPendingReply<QDBusUnixFileDescriptor> reply(*watcher);
            if (reply.isError()) {
                cancelImport(brokerError(reply.error()));
                return;
            }
            auto descriptor = reply.value();
            const Fd channel(descriptor.takeFileDescriptor());
            if (!writePassword(channel.get(), m_password.bytes())) {
                cancelImport(text("Could not write to the one-time password channel."));
                return;
            }
            m_password.clear();
            m_phase = Phase::PasswordSent;
        });
        // The pending reply can still own the channel. Finish only after that reply is released.
        connect(watcher, &QObject::destroyed, this, [this, generation] {
            if (generation == m_generation && m_phase == Phase::PasswordSent)
                finishImport();
        });
    }

    void finishImport()
    {
        m_phase = Phase::Finishing;
        setStatus(text("Completing import…"), true);
        call<QString>(*m_importBus, m_owner, QStringLiteral("FinishImport"), {m_operation},
            [this](const auto &reply) {
                if (reply.isError() && reply.error().type() != QDBusError::InvalidSignature) {
                    if (reply.error().type() == QDBusError::NoReply ||
                        reply.error().type() == QDBusError::Timeout ||
                        reply.error().type() == QDBusError::TimedOut ||
                        reply.error().type() == QDBusError::Disconnected) {
                        m_outcomeUnknown = true;
                        cancelImport(text("Refresh before retrying the import."));
                    } else {
                        cancelImport(brokerError(reply.error()));
                    }
                    return;
                }
                const auto message = reply.reply();
                QString id;
                if ((!message.service().isEmpty() && message.service() != m_owner)
                    || !SferaUi::parseCredentialId(message, id)) {
                    m_outcomeUnknown = true;
                    endImport(text("The service returned an invalid import result."));
                    return;
                }
                closeImport();
                refresh(id, text("Import succeeded. %1"));
            });
    }

    void cancelImport(QString status)
    {
        if (m_phase == Phase::ResolvingOwner) {
            endImport(std::move(status));
            return;
        }
        m_password.clear();
        m_cancelStatus = std::move(status);
        m_phase = Phase::Cancelling;
        setStatus(text("Closing the import operation…"), true);
        if (!m_operation.isEmpty())
            sendCancel();
    }

    void sendCancel()
    {
        call<void>(*m_importBus, m_owner, QStringLiteral("Cancel"), {m_operation},
                   [this](const auto &) { endImport(m_cancelStatus); });
    }

    void closeImport()
    {
        m_password.clear();
        m_phase = Phase::Idle;
        m_operation.clear();
        if (m_importBus) {
            ++m_generation;
            QDBusConnection::disconnectFromBus(m_importConnectionName);
            m_importBus.reset();
        }
    }

    void endImport(QString status)
    {
        closeImport();
        setStatus(status);
    }

    void signFile()
    {
        const auto *selected = selection();
        if (!selected || !m_sign->isEnabled())
            return;
        const auto id = selected->id;
        const auto format = signatureFormat(selected->certificate.publicKey().algorithm());
        if (format.isEmpty())
            return;
        chooseFile(QFileDialog::AcceptOpen, text("Choose a File to Sign"), {}, {},
                   [this, id, format](const QString &path) {
                       if (!path.isEmpty())
                           checkOwner(m_bus, [this, path, id, format] { signFile(path, id, format); });
                   });
    }

    void signFile(const QString &path, const QString &id, const QString &format)
    {
        QString error;
        auto input = openInput(path, error);
        if (!input) {
            setStatus(error);
            return;
        }
        QFile file;
        if (!file.open(input->get(), QIODevice::ReadOnly)) {
            setStatus(text("Could not open the file to sign."));
            return;
        }
        const auto data = file.read(MaxInput + 1);
        if (file.error() != QFileDevice::NoError) {
            setStatus(text("Could not read the file to sign."));
            return;
        }
        if (data.size() > MaxInput) {
            setStatus(text("Select a file no larger than 16 MiB."));
            return;
        }
        auto *watcher = request(m_bus, m_owner, QStringLiteral("Sign"), {id, data}, ReplyMode::Interactive);
        m_pendingSign = watcher;
        setStatus(text("Waiting for signing authorization and signature…"), true);
        await<QByteArray>(watcher, [this, watcher, path, format](const auto &reply) {
            if (m_pendingSign != watcher)
                return;
            m_pendingSign = nullptr;
            updateActions();
            if (reply.isError()) {
                setStatus(brokerError(reply.error()));
                return;
            }
            const auto signature = reply.value();
            if (signature.isEmpty()) {
                setStatus(text("The service returned no signature."));
                return;
            }
            saveOutput(text("Save Raw Detached Signature"), path + QStringLiteral(".sig"),
                       text("Signature files (*.sig)"), signature, [this, format](bool saved) {
                setStatus(saved ? text("Raw detached signature saved (%1). Verify using the original file "
                                       "and the exported public certificate.").arg(format)
                                : text("No signature file was saved."));
            });
        });
    }

    void stopWaitingForSign()
    {
        auto *watcher = std::exchange(m_pendingSign, nullptr);
        watcher->disconnect(this);
        watcher->deleteLater();
        setStatus(text("Stopped waiting. The broker may still finish signing; no signature was saved."));
    }

    void exportCertificate()
    {
        const auto *selected = selection();
        if (!selected)
            return;
        const auto pem = selected->certificate.toPem();
        if (pem.isEmpty()) {
            setStatus(text("Could not encode the public certificate."));
            return;
        }
        const auto suggested = selected->id.mid(7) + QStringLiteral(".pem");
        saveOutput(text("Export Public Certificate"), suggested,
                   text("PEM certificates (*.pem)"), pem, [this](bool saved) {
            setStatus(saved ? text("Public certificate saved. No private key was exported.")
                            : text("No certificate file was saved."));
        });
    }

    void confirmDelete()
    {
        const auto *selected = selection();
        if (!selected || !m_delete->isEnabled())
            return;
        const auto id = selected->id;
        auto *confirmation = new QMessageBox(QMessageBox::Warning, text("Delete Personal Certificate"),
            text("Permanently delete this personal certificate and its private key from Sfera?\n\n%1\n%2")
                .arg(name(selected->certificate.subjectDisplayName()), id),
            QMessageBox::Cancel, this);
        confirmation->setTextFormat(Qt::PlainText);
        auto *remove = confirmation->addButton(text("&Delete"), QMessageBox::DestructiveRole);
        confirmation->setDefaultButton(QMessageBox::Cancel);
        confirmation->setEscapeButton(QMessageBox::Cancel);
        m_busy = true;
        updateActions();
        openDialog(confirmation, [this, confirmation, remove, id](int) {
            if (confirmation->clickedButton() != remove) {
                m_busy = false;
                updateActions();
            } else {
                checkOwner(m_bus, [this, id] { deleteCertificate(id); });
            }
        });
    }

    void deleteCertificate(const QString &id)
    {
        auto *watcher = request(m_bus, m_owner, QStringLiteral("Delete"), {id}, ReplyMode::Interactive);
        m_pendingDelete = watcher;
        setStatus(text("Waiting for deletion authorization and result…"), true);
        await<void>(watcher, [this, watcher, id](const auto &reply) {
            if (m_pendingDelete != watcher)
                return;
            m_pendingDelete = nullptr;
            const auto message = reply.reply();
            if (message.type() == QDBusMessage::ReplyMessage && message.signature().isEmpty()) {
                refresh({}, text("Personal certificate and private key deleted. %1"));
                return;
            }
            const auto error = reply.isError() ? reply.error() : QDBusError(QDBusError::InvalidSignature, {});
            if (serviceAbsent(error))
                clearSnapshot();
            switch (error.type()) {
            case QDBusError::NoReply:
            case QDBusError::Timeout:
            case QDBusError::TimedOut:
            case QDBusError::Disconnected:
            case QDBusError::NoServer:
            case QDBusError::InvalidSignature:
                m_outcomeUnknown = true;
                refresh(id, text("Checking the list after deletion. %1"));
                return;
            case QDBusError::UnknownMethod:
                m_noDeleteOwner = m_owner;
                setStatus(deleteUnsupportedMessage());
                return;
            default:
                break;
            }
            if (error.name() == QStringLiteral("ru.medusa.sfera.Error.NotFound")) {
                refresh(id, text("The selected personal certificate was not found. %1"));
            } else if (error.name() == QStringLiteral("ru.medusa.sfera.Error.InvalidInput")) {
                setStatus(text("Sfera rejected the certificate ID."));
            } else {
                setStatus(brokerError(error));
            }
        });
    }

    void stopWaitingForDelete()
    {
        auto *watcher = std::exchange(m_pendingDelete, nullptr);
        watcher->disconnect(this);
        watcher->deleteLater();
        m_outcomeUnknown = true;
        refresh({}, text("Stopped waiting for deletion. %1"));
    }

    template<typename Done>
    void saveOutput(const QString &title, const QString &path, const QString &filter, const QByteArray &bytes, Done done)
    {
        chooseFile(QFileDialog::AcceptSave, title, path, filter,
                   [this, title, filter, bytes, done = std::move(done)](const QString &path) {
            if (path.isEmpty()) {
                done(false);
                return;
            }
            const auto error = publish(path, bytes);
            if (error.isEmpty()) {
                done(true);
                return;
            }
            auto *warning = new QMessageBox(QMessageBox::Warning, title,
                error + u'\n' + text("Choose a different output path."),
                QMessageBox::Retry | QMessageBox::Cancel, this);
            warning->setDefaultButton(QMessageBox::Retry);
            openDialog(warning, [this, title, path, filter, bytes, done](int result) {
                if (result == QMessageBox::Retry)
                    saveOutput(title, path, filter, bytes, done);
                else
                    done(false);
            });
        });
    }

    QDBusConnection m_bus;
    const QString m_importConnectionName =
        QStringLiteral("sfera-import-") + QUuid::createUuid().toString(QUuid::WithoutBraces);
    std::optional<QDBusConnection> m_importBus;
    QList<Certificate> m_certificates;
    QPushButton *m_compare;
    QPushButton *m_import;
    QPushButton *m_refresh;
    QPushButton *m_sign;
    QPushButton *m_export;
    QPushButton *m_delete;
    QPushButton *m_cancel;
    QTableWidget *m_table;
    QPlainTextEdit *m_details;
    QLabel *m_status;
    QDBusPendingCallWatcher *m_pendingSign = nullptr;
    QDBusPendingCallWatcher *m_pendingDelete = nullptr;
    Phase m_phase = Phase::Idle;
    bool m_busy = false;
    bool m_outcomeUnknown = false;
    QString m_noDeleteOwner;
    quint64 m_generation = 0;
    QString m_owner;
    QStringList m_implemented;
    PasswordBuffer m_password;
    QString m_operation;
    QString m_cancelStatus;
};

class TrustPanel : public QWidget {
public:
    explicit TrustPanel(QWidget *parent) : QWidget(parent)
    {
        auto *layout = new QVBoxLayout(this);
        auto *description = new QLabel(
            text("Select a CA to add or remove a Niti-managed system trust anchor. "
                 "The list does not show which certificates applications trust."),
            this);
        description->setTextFormat(Qt::PlainText);
        description->setWordWrap(true);
        layout->addWidget(description);

        m_refresh = new QPushButton(text("&Refresh"), this);
        m_refresh->setEnabled(false);
        layout->addWidget(m_refresh, 0, Qt::AlignLeft);

        auto *systemSection = new QGroupBox(text("System trust anchor labels"), this);
        auto *systemLayout = new QVBoxLayout(systemSection);
        m_systemStatus = addStatus(systemLayout, systemSection);
        m_anchors = new QListWidget(systemSection);
        m_anchors->setAccessibleName(text("System trust anchors"));
        m_anchors->setEditTriggers(QAbstractItemView::NoEditTriggers);
        systemLayout->addWidget(m_anchors);
        layout->addWidget(systemSection, 1);

        auto *managedSection = new QGroupBox(text("Niti-managed CA metadata"), this);
        auto *managedLayout = new QVBoxLayout(managedSection);
        m_managedStatus = addStatus(managedLayout, managedSection);
        m_candidates = new QTableWidget(0, 5, managedSection);
        m_candidates->setAccessibleName(text("Niti-managed CA metadata"));
        m_candidates->setHorizontalHeaderLabels({text("Subject"), text("Issuer"), text("CA source"),
                                                 text("Niti-managed anchor"), text("Credential ID")});
        m_candidates->horizontalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);
        m_candidates->verticalHeader()->hide();
        m_candidates->setHorizontalScrollMode(QAbstractItemView::ScrollPerPixel);
        m_candidates->setEditTriggers(QAbstractItemView::NoEditTriggers);
        m_candidates->setSelectionBehavior(QAbstractItemView::SelectRows);
        m_candidates->setSelectionMode(QAbstractItemView::SingleSelection);
        m_candidates->setWordWrap(false);
        managedLayout->addWidget(m_candidates);
        auto *actions = new QHBoxLayout;
        m_add = new QPushButton(text("&Add Anchor…"), managedSection);
        m_remove = new QPushButton(text("Re&move Anchor…"), managedSection);
        actions->addWidget(m_add);
        actions->addWidget(m_remove);
        actions->addStretch();
        managedLayout->addLayout(actions);
        m_writeStatus = addStatus(managedLayout, managedSection);
        layout->addWidget(managedSection, 1);

        connect(m_refresh, &QPushButton::clicked, this, [this] { refresh(Refresh::Explicit); });
        connect(m_candidates, &QTableWidget::itemSelectionChanged, this, &TrustPanel::updateActions);
        connect(m_add, &QPushButton::clicked, this, [this] { confirmTrust(true); });
        connect(m_remove, &QPushButton::clicked, this, [this] { confirmTrust(false); });
        updateActions();
    }

    void activate()
    {
        if (m_client)
            return;
        const auto bus = QDBusConnection::systemBus();
        m_client = new TrustClient(bus, this);
        auto *ownerWatcher = new QDBusServiceWatcher(QStringLiteral("org.niti.v1"), bus,
            QDBusServiceWatcher::WatchForOwnerChange, this);
        connect(ownerWatcher, &QDBusServiceWatcher::serviceOwnerChanged, this,
            [this](const QString &, const QString &, const QString &newOwner) {
                m_writerUnavailable = false;
                refresh(newOwner.isEmpty() ? Refresh::Offline : Refresh::Automatic);
            });
        refresh(Refresh::Automatic);
    }

private:
    enum class Refresh { Automatic, Explicit, Offline };

    static QLabel *addStatus(QVBoxLayout *layout, QWidget *parent)
    {
        auto *label = new QLabel(parent);
        label->setTextFormat(Qt::PlainText);
        label->setWordWrap(true);
        layout->addWidget(label);
        return label;
    }

    void refresh(Refresh reason)
    {
        const auto generation = ++m_refreshGeneration;
        if (m_confirmation)
            std::exchange(m_confirmation, nullptr)->reject();
        m_snapshot = 0;
        m_rows.clear();
        m_pendingSnapshots = reason == Refresh::Offline ? 0 : 2;
        updateActions();
        m_anchors->clear();
        m_candidates->setRowCount(0);
        if (!m_outcomeUnknown && !m_writing && !m_writerUnavailable)
            m_writeStatus->clear();
        if (reason == Refresh::Offline) {
            showStatus(m_systemStatus, text("System trust is unavailable."));
            showStatus(m_managedStatus, text("Managed CA metadata is unavailable."));
            return;
        }

        m_systemStatus->setText(text("Loading system trust…"));
        m_managedStatus->setText(text("Loading managed CA metadata…"));
        m_client->refresh([this, generation](const QStringList &labels, bool available) {
            if (generation != m_refreshGeneration)
                return;
            if (!available) {
                showStatus(m_systemStatus, text("System trust is unavailable."));
            } else if (labels.isEmpty()) {
                showStatus(m_systemStatus, text("No system trust anchors found."));
            } else {
                for (const auto &label : labels)
                    m_anchors->addItem(label.isEmpty() ? text("(Unnamed trust anchor)") : label);
                m_systemStatus->clear();
            }
            finishSnapshot();
        });
        m_client->refreshManaged([this, generation, reason](const QList<ManagedTrustCandidate> &candidates, bool available) {
            if (generation != m_refreshGeneration)
                return;
            m_snapshot = available ? m_client->snapshot() : 0;
            if (m_snapshot && m_outcomeUnknown && reason == Refresh::Explicit) {
                m_outcomeUnknown = false;
                m_writeStatus->clear();
            }
            if (!m_snapshot) {
                showStatus(m_managedStatus, text("Managed CA metadata is unavailable."));
            } else if (candidates.isEmpty()) {
                showStatus(m_managedStatus, text("No managed CA candidates or anchors found."));
            } else {
                m_rows = candidates;
                m_candidates->setRowCount(candidates.size());
                int row = 0;
                for (const auto &candidate : candidates) {
                    m_candidates->setItem(row, 0, new QTableWidgetItem(candidate.subject));
                    m_candidates->setItem(row, 1, new QTableWidgetItem(candidate.issuer));
                    m_candidates->setItem(row, 2, new QTableWidgetItem(
                        candidate.sourceAvailable ? text("Verified source available") : text("Verified source unavailable")));
                    m_candidates->setItem(row, 3, new QTableWidgetItem(
                        candidate.managedAnchor ? text("Present") : text("Not present")));
                    m_candidates->setItem(row, 4, new QTableWidgetItem(candidate.credentialId));
                    ++row;
                }
                m_managedStatus->clear();
            }
            finishSnapshot();
        });
    }

    void finishSnapshot()
    {
        if (--m_pendingSnapshots == 0)
            updateActions();
    }

    const ManagedTrustCandidate *selectedCandidate() const
    {
        if (!m_snapshot || m_snapshot != m_client->snapshot() || m_pendingSnapshots || m_confirmation
            || m_writing || m_outcomeUnknown || m_writerUnavailable)
            return nullptr;
        const auto selection = m_candidates->selectionModel()->selectedRows();
        if (selection.size() != 1)
            return nullptr;
        return &m_rows.at(selection.first().row());
    }

    void updateActions()
    {
        m_refresh->setEnabled(m_client && !m_pendingSnapshots && !m_confirmation && !m_writing);
        const auto *row = selectedCandidate();
        m_add->setEnabled(row && row->sourceAvailable);
        m_remove->setEnabled(row && row->managedAnchor);
    }

    void confirmTrust(bool trusted)
    {
        const auto *row = selectedCandidate();
        if (!row || !(trusted ? row->sourceAvailable : row->managedAnchor))
            return;
        const auto id = row->credentialId;
        const auto question = trusted
            ? text("Add this CA as a system trust anchor? Applications using system trust may accept "
                   "certificates issued by this CA.\n\nFingerprint: %1")
            : text("Remove this Niti-managed system trust anchor? Other stores may still trust this CA."
                   "\n\nFingerprint: %1");
        auto *dialog = new QMessageBox(QMessageBox::Warning, text("Change System Trust"),
            question.arg(id), QMessageBox::Cancel, this);
        dialog->setTextFormat(Qt::PlainText);
        auto *accept = trusted ? dialog->addButton(text("&Add Anchor"), QMessageBox::AcceptRole)
                               : dialog->addButton(text("Re&move Anchor"), QMessageBox::DestructiveRole);
        dialog->setDefaultButton(QMessageBox::Cancel);
        dialog->setEscapeButton(QMessageBox::Cancel);
        m_confirmation = dialog;
        updateActions();
        connect(dialog, &QDialog::finished, this, [this, dialog, accept, id, trusted, snapshot = m_snapshot](int) {
            dialog->deleteLater();
            if (dialog != m_confirmation)
                return;
            m_confirmation = nullptr;
            m_snapshot = 0;
            if (dialog->clickedButton() != accept || snapshot != m_client->snapshot()) {
                m_client->invalidateSnapshot();
                updateActions();
                showStatus(m_writeStatus, text("No request was sent. Refresh before changing system trust."));
                return;
            }
            m_writing = true;
            updateActions();
            showStatus(m_writeStatus, text("Waiting for authorization and the system trust result…"));
            m_client->setTrust(snapshot, id, trusted, [this, generation = m_refreshGeneration](TrustClient::Outcome outcome) {
                finishTrust(generation, outcome);
            });
        });
        dialog->open();
    }

    void finishTrust(quint64 generation, TrustClient::Outcome outcome)
    {
        using Outcome = TrustClient::Outcome;
        m_writing = false;
        if (generation != m_refreshGeneration && outcome != Outcome::Unknown) {
            m_writeStatus->clear();
            updateActions();
            return;
        }
        QString status;
        switch (outcome) {
        case Outcome::Success:
            status = text("Request succeeded. The anchor may already have been in this state. "
                          "Refresh to see current system trust.");
            break;
        case Outcome::Unavailable:
            status = text("System trust is unavailable. No request was sent. Refresh to read the list again.");
            break;
        case Outcome::Denied:
            status = text("Authorization denied. System trust was not changed. Refresh to read the list again.");
            break;
        case Outcome::NotInstalled:
            m_writerUnavailable = true;
            status = text("This Niti service cannot change system trust. Changes are disabled.");
            break;
        case Outcome::Unknown:
            m_outcomeUnknown = true;
            status = text("The result is unknown. Use Refresh to read the current anchors before making "
                          "another change. The list cannot confirm the result of this request.");
            break;
        case Outcome::Failed:
            status = text("The system trust request failed. Refresh to read the list again.");
            break;
        }
        updateActions();
        showStatus(m_writeStatus, status);
    }

    static void showStatus(QLabel *label, const QString &status)
    {
        label->setText(status);
        if (!label->isVisible())
            return;
#if QT_VERSION >= QT_VERSION_CHECK(6, 8, 0)
        QAccessibleAnnouncementEvent event(label, status);
#else
        QAccessibleEvent event(label, QAccessible::Alert);
#endif
        QAccessible::updateAccessibility(&event);
    }

    TrustClient *m_client = nullptr;
    QPushButton *m_refresh;
    QPushButton *m_add;
    QPushButton *m_remove;
    QLabel *m_systemStatus;
    QLabel *m_managedStatus;
    QLabel *m_writeStatus;
    QListWidget *m_anchors;
    QTableWidget *m_candidates;
    QList<ManagedTrustCandidate> m_rows;
    QMessageBox *m_confirmation = nullptr;
    quint64 m_snapshot = 0;
    bool m_writing = false;
    bool m_outcomeUnknown = false;
    bool m_writerUnavailable = false;
    quint64 m_refreshGeneration = 0;
    int m_pendingSnapshots = 0;
};

} // namespace

class SferaKCM : public KCModule {
    Q_OBJECT

public:
    explicit SferaKCM(QObject *parent, const KPluginMetaData &metaData)
        : KCModule(parent, metaData)
    {
        setButtons({});
        auto *container = widget();
        auto *layout = new QVBoxLayout(container);
        layout->setContentsMargins(0, 0, 0, 0);
        auto *tabs = new QTabWidget(container);
        tabs->addTab(new Panel(tabs), text("Personal Certificates"));
        tabs->addTab(new MachinePanel(tabs), text("Machine Certificates"));
        auto *trust = new TrustPanel(tabs);
        tabs->addTab(trust, text("System Trust"));
        connect(tabs, &QTabWidget::currentChanged, trust, [tabs, trust](int) {
            if (tabs->currentWidget() == trust)
                trust->activate();
        });
        layout->addWidget(tabs);
    }
};

K_PLUGIN_CLASS_WITH_JSON(SferaKCM, "kcm_sfera.json")
#include "client.moc"
