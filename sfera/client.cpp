#include "client_input.h"
#include "machine_panel.h"
#include "trust_client.h"

#include <KCModule>
#include <KPluginFactory>
#include <QAccessible>
#include <QByteArray>
#include <QComboBox>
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
#include <QFormLayout>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QIcon>
#include <QInputMethodEvent>
#include <QKeyEvent>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QMenu>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QResizeEvent>
#include <QScrollArea>
#include <QShortcut>
#include <QSignalBlocker>
#include <QSplitter>
#include <QSslCertificate>
#include <QSslKey>
#include <QStringEncoder>
#include <QStringList>
#include <QTabWidget>
#include <QTableWidget>
#include <QTemporaryFile>
#include <QToolButton>
#include <QUuid>
#include <QVBoxLayout>
#include <QWidgetAction>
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

QLabel *plainLabel(QWidget *parent, const QString &value = {})
{
    auto *label = new QLabel(value, parent);
    label->setTextFormat(Qt::PlainText);
    label->setWordWrap(true);
    return label;
}

QLabel *heading(QWidget *parent)
{
    auto *label = plainLabel(parent);
    auto font = label->font();
    font.setBold(true);
    label->setFont(font);
    return label;
}

QLineEdit *searchBox(QWidget *parent, const QString &prompt)
{
    auto *search = new QLineEdit(parent);
    search->setClearButtonEnabled(true);
    search->setAccessibleName(prompt);
    search->setPlaceholderText(prompt);
    auto *find = new QShortcut(QKeySequence::Find, parent);
    find->setContext(Qt::WidgetWithChildrenShortcut);
    QObject::connect(find, &QShortcut::activated, search, [search] {
        search->setFocus();
        search->selectAll();
    });
    return search;
}

QLabel *detailField(QFormLayout *form, const QString &caption)
{
    auto *value = plainLabel(form->parentWidget());
    value->setTextInteractionFlags(Qt::TextSelectableByMouse | Qt::TextSelectableByKeyboard);
    value->setAccessibleName(caption);
    form->addRow(caption, value);
    return value;
}

class Browser : public QSplitter {
public:
    explicit Browser(QWidget *parent) : QSplitter(parent)
    {
        setChildrenCollapsible(false);
        list = addPane();
        details = addPane();
        setStretchFactor(1, 1);
    }

    QVBoxLayout *list;
    QVBoxLayout *details;

protected:
    void resizeEvent(QResizeEvent *event) override
    {
        const int sideBySide = list->minimumSize().width() + details->minimumSize().width() + handleWidth();
        const auto direction = event->size().width() < sideBySide ? Qt::Vertical : Qt::Horizontal;
        if (direction != orientation())
            setOrientation(direction);
        QSplitter::resizeEvent(event);
    }

private:
    QVBoxLayout *addPane()
    {
        auto *area = new QScrollArea;
        area->setFrameShape(QFrame::NoFrame);
        area->setWidgetResizable(true);
        auto *pane = new QWidget;
        auto *layout = new QVBoxLayout(pane);
        area->setWidget(pane);
        addWidget(area);
        return layout;
    }
};

class Panel : public QWidget {
public:
    explicit Panel(QWidget *parent)
        : QWidget(parent)
        , m_bus(QDBusConnection::sessionBus())
    {
        auto *layout = new QVBoxLayout(this);
        auto *browser = new Browser(this);
        layout->addWidget(browser, 1);
        buildFilters(browser->list);
        m_import = new QAction(QIcon::fromTheme(QStringLiteral("user-identity")), text("&Personal · PKCS#12…"), this);
        m_import->setObjectName(QStringLiteral("personalImport"));
        m_machine = new MachinePanel(this, m_import, true);
        m_list = m_machine->list();
        browser->list->addWidget(m_machine, 1);
        buildDetails(browser->details);

        auto *statusRow = new QHBoxLayout;
        m_status = new QLabel(this);
        m_status->setTextFormat(Qt::PlainText);
        m_status->setWordWrap(true);
        statusRow->addWidget(m_status, 1);
        m_cancel = new QPushButton(text("Cancel Imp&ort"), this);
        statusRow->addWidget(m_cancel);
        layout->addLayout(statusRow);

        connect(m_compare, &QPushButton::clicked, this, [this] { compareFingerprint(); });
        connect(m_import, &QAction::triggered, this, [this] { startImport(); });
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
        connect(m_list, &QListWidget::itemSelectionChanged, this, [this] {
            m_preferredId.clear();
            showDetails();
            updateActions();
        });
        m_machine->catalogChanged = [this] { rebuildFilters(); };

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

    void buildFilters(QVBoxLayout *layout)
    {
        auto *tools = new QHBoxLayout;
        m_search = searchBox(this, text("Name or issuer…"));
        m_search->setObjectName(QStringLiteral("certificateSearch"));
        tools->addWidget(m_search, 1);
        auto *filter = new QToolButton(this);
        filter->setObjectName(QStringLiteral("certificateFilter"));
        filter->setIcon(QIcon::fromTheme(QStringLiteral("view-filter")));
        filter->setText(text("&Filter"));
        filter->setToolButtonStyle(Qt::ToolButtonTextBesideIcon);
        auto *popup = new QMenu(filter);
        popup->setObjectName(QStringLiteral("certificateFilterPopup"));
        filter->setMenu(popup);
        filter->setPopupMode(QToolButton::InstantPopup);
        tools->addWidget(filter);
        m_refresh = new QPushButton(QIcon::fromTheme(QStringLiteral("view-refresh")), text("&Refresh"), this);
        m_refresh->setToolTip(text("Refresh personal certificates"));
        tools->addWidget(m_refresh);
        layout->addLayout(tools);

        auto *panel = new QWidgetAction(popup);
        auto *filters = new QWidget;
        panel->setDefaultWidget(filters);
        popup->addAction(panel);
        auto *form = new QFormLayout(filters);
        form->setRowWrapPolicy(QFormLayout::WrapLongRows);
        auto *caption = heading(filters);
        caption->setText(text("Filters"));
        m_reset = new QPushButton(text("Rese&t"), filters);
        m_reset->setObjectName(QStringLiteral("certificateReset"));
        form->addRow(caption, m_reset);
        auto combo = [this, filters, form](const QString &id, const QString &label, const QStringList &choices) {
            auto *field = new QComboBox(filters);
            field->setObjectName(id);
            field->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
            field->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
            field->addItems(choices);
            form->addRow(label, field);
            connect(field, &QComboBox::currentIndexChanged, this, [this] { applyFilters(); });
            return field;
        };
        m_scope = combo(QStringLiteral("certificateScope"), text("&Belongs to:"),
                        {text("All certificates"), text("Personal"), text("Machine")});
        m_expiry = combo(QStringLiteral("certificateExpiry"), text("E&xpiry:"),
                         {text("Any date"), text("Not expired"), text("Expired")});
        m_issuer = combo(QStringLiteral("certificateIssuer"), text("Iss&uer:"), {text("All issuers")});
        m_showResults = new QPushButton(filters);
        m_showResults->setObjectName(QStringLiteral("certificateShowResults"));
        form->addRow(m_showResults);
        connect(popup, &QMenu::aboutToShow, m_scope, [this] { m_scope->setFocus(); }, Qt::QueuedConnection);
        connect(m_showResults, &QPushButton::clicked, this, [this, popup] {
            popup->close();
            m_list->setFocus();
            if (auto *item = m_list->currentItem())
                m_list->scrollToItem(item);
        });
        m_count = heading(this);
        m_count->setObjectName(QStringLiteral("certificateCount"));
        layout->addWidget(m_count);
        connect(m_search, &QLineEdit::textChanged, this, [this] { applyFilters(); });
        connect(m_reset, &QPushButton::clicked, this, [this] {
            m_search->clear();
            m_scope->setCurrentIndex(0);
            m_expiry->setCurrentIndex(0);
            m_issuer->setCurrentIndex(0);
            m_scope->setFocus();
        });
    }

    void buildDetails(QVBoxLayout *layout)
    {
        m_title = heading(this);
        layout->addWidget(m_title);
        m_kind = plainLabel(this);
        layout->addWidget(m_kind);
        auto *actions = new QHBoxLayout;
        m_sign = new QPushButton(QIcon::fromTheme(QStringLiteral("document-sign")), text("&Sign File…"), this);
        m_sign->setDefault(true);
        m_export = new QPushButton(QIcon::fromTheme(QStringLiteral("document-export")), text("&Export Certificate…"), this);
        m_export->setToolTip(text("Save only the public certificate"));
        actions->addWidget(m_sign);
        actions->addWidget(m_export);
        actions->addStretch();
        layout->addLayout(actions);

        m_summary = new QWidget(this);
        auto *form = new QFormLayout(m_summary);
        form->setContentsMargins(0, 0, 0, 0);
        form->setRowWrapPolicy(QFormLayout::WrapLongRows);
        m_subject = detailField(form, text("Owner:"));
        m_issuedBy = detailField(form, text("Issuer:"));
        m_until = detailField(form, text("Valid until:"));
        layout->addWidget(m_summary);
        m_fingerprint = new QLineEdit(this);
        m_fingerprint->setReadOnly(true);
        m_fingerprint->setAccessibleName(text("SHA-256 fingerprint"));
        m_fingerprintLabel = new QLabel(text("SHA-256 fingerprint:"), this);
        m_fingerprintLabel->setBuddy(m_fingerprint);
        layout->addWidget(m_fingerprintLabel);
        layout->addWidget(m_fingerprint);
        m_compare = new QPushButton(text("&Compare Fingerprint…"), this);
        layout->addWidget(m_compare, 0, Qt::AlignLeft);
        m_technical = new QToolButton(this);
        m_technical->setText(text("Tec&hnical details"));
        m_technical->setToolButtonStyle(Qt::ToolButtonTextBesideIcon);
        m_technical->setArrowType(Qt::RightArrow);
        m_technical->setCheckable(true);
        m_technical->setAutoRaise(true);
        layout->addWidget(m_technical, 0, Qt::AlignLeft);
        m_details = new QPlainTextEdit(this);
        m_details->setObjectName(QStringLiteral("certificateDetails"));
        m_details->setAccessibleName(text("Selected certificate details"));
        m_details->setReadOnly(true);
        layout->addWidget(m_details);
        connect(m_technical, &QToolButton::toggled, this, [this](bool open) {
            m_technical->setArrowType(open ? Qt::DownArrow : Qt::RightArrow);
            m_details->setVisible(open);
        });
        layout->addWidget(m_machine->loadButton(), 0, Qt::AlignLeft);
        layout->addStretch();
        m_delete = new QPushButton(QIcon::fromTheme(QStringLiteral("edit-delete")), text("&Delete Certificate…"), this);
        layout->addWidget(m_delete, 0, Qt::AlignLeft);
        if (auto *machineDelete = m_machine->deleteButton())
            layout->addWidget(machineDelete, 0, Qt::AlignLeft);
        m_deleteNote = plainLabel(this, text("Deleting the certificate also deletes its private key."));
        layout->addWidget(m_deleteNote);
    }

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

    const QListWidgetItem *selectedItem() const
    {
        const auto *item = m_list->currentItem();
        return item && item->isSelected() && !item->isHidden() ? item : nullptr;
    }

    std::optional<Certificate> selection() const
    {
        const auto *item = selectedItem();
        if (!item || !item->data(MachinePanel::PersonalId).isValid())
            return std::nullopt;
        return Certificate{item->data(MachinePanel::PersonalId).toString(),
                           item->data(MachinePanel::CertificateData).value<QSslCertificate>()};
    }

    bool supports(QLatin1StringView operation) const
    {
        return !m_owner.isEmpty() && m_bus.isConnected() && m_implemented.contains(operation);
    }

    void updateActions()
    {
        const auto selected = selection();
        const bool canSign = selected && supports(QLatin1StringView("sign"))
            && !signatureFormat(selected->certificate.publicKey().algorithm()).isEmpty();
        const bool canDelete = selected && supports(QLatin1StringView("delete")) && m_owner != m_noDeleteOwner;
        m_compare->setVisible(!selectedItem() || selected.has_value());
        m_compare->setEnabled(!m_busy);
        m_refresh->setEnabled(!m_busy);
        m_import->setEnabled(!m_busy && supports(QLatin1StringView("import-pkcs12")) &&
                             m_bus.connectionCapabilities().testFlag(QDBusConnection::UnixFileDescriptorPassing));
        m_sign->setVisible(canSign);
        m_sign->setEnabled(!m_busy && canSign);
        m_export->setVisible(selected.has_value());
        m_export->setEnabled(!m_busy && selected);
        m_delete->setVisible(canDelete);
        m_deleteNote->setVisible(canDelete);
        m_delete->setEnabled(!m_busy && canDelete);
        const bool waiting = m_pendingSign || m_pendingDelete;
        m_cancel->setText(waiting ? text("Stop &Waiting") : text("Cancel Imp&ort"));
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

    void rebuildFilters(const QString &preferredId = {})
    {
        QStringList issuers;
        for (int row = 0; row < m_list->count(); ++row) {
            auto *item = m_list->item(row);
            const auto cert = item->data(MachinePanel::CertificateData).value<QSslCertificate>();
            const bool machine = item->data(MachinePanel::MachineId).isValid();
            const auto scope = machine ? text("Machine") : text("Personal");
            item->setIcon(QIcon::fromTheme(machine ? QStringLiteral("computer") : QStringLiteral("user-identity")));
            if (cert.isNull()) {
                item->setText(text("Machine · Details not loaded\n%1").arg(item->data(MachinePanel::MachineId).toString()));
            } else {
                const auto issuer = name(cert.issuerDisplayName());
                issuers.append(issuer);
                auto subtitle = text("%1 · %2").arg(scope, issuer);
                if (cert.expiryDate().isValid() && cert.expiryDate() < QDateTime::currentDateTimeUtc())
                    subtitle = text("%1 · Expired · %2").arg(scope, issuer);
                item->setText(text("%1\n%2").arg(name(cert.subjectDisplayName()), subtitle));
            }
        }
        issuers.removeDuplicates();
        issuers.sort(Qt::CaseInsensitive);
        const auto issuer = m_issuer->currentIndex() > 0 ? m_issuer->currentText() : QString{};
        if (!issuer.isEmpty() && !issuers.contains(issuer))
            issuers.append(issuer);
        const QSignalBlocker blocker(m_issuer);
        m_issuer->clear();
        m_issuer->addItem(text("All issuers"));
        m_issuer->addItems(issuers);
        m_issuer->setCurrentIndex(issuers.indexOf(issuer) + 1);
        applyFilters(preferredId);
    }

    void applyFilters(const QString &preferredId = {})
    {
        const auto query = m_search->text().trimmed();
        const auto scope = m_scope->currentIndex();
        const auto expiry = m_expiry->currentIndex();
        const bool byIssuer = m_issuer->currentIndex() > 0;
        const auto now = QDateTime::currentDateTimeUtc();
        auto *selected = m_list->currentItem();
        QListWidgetItem *preferred = nullptr;
        QListWidgetItem *first = nullptr;
        int count = 0;
        int unloaded = 0;
        for (int row = 0; row < m_list->count(); ++row) {
            auto *item = m_list->item(row);
            const auto cert = item->data(MachinePanel::CertificateData).value<QSslCertificate>();
            const auto id = item->data(MachinePanel::MachineId).toString();
            const bool machine = !id.isEmpty();
            const bool inScope = scope == 0 || scope == (machine ? 2 : 1);
            const bool match = inScope
                && (query.isEmpty() || cert.subjectDisplayName().contains(query, Qt::CaseInsensitive)
                    || cert.issuerDisplayName().contains(query, Qt::CaseInsensitive)
                    || id.contains(query, Qt::CaseInsensitive))
                && (!byIssuer || (!cert.isNull() && name(cert.issuerDisplayName()) == m_issuer->currentText()))
                && (!expiry || (cert.expiryDate().isValid() && (cert.expiryDate() < now) == (expiry == 2)));
            const bool lookup = inScope && machine && cert.isNull() && !match;
            if (lookup)
                ++unloaded;
            item->setHidden(!match && !lookup);
            if (!match)
                continue;
            ++count;
            if (!first)
                first = item;
            if (!preferredId.isEmpty() && item->data(MachinePanel::PersonalId).toString() == preferredId)
                preferred = item;
        }
        if (preferred || !selected || selected->isHidden() || !selected->isSelected()) {
            m_list->clearSelection();
            m_list->setCurrentItem(preferred ? preferred : first, QItemSelectionModel::ClearAndSelect);
        }
        const bool filtered = !m_search->text().isEmpty() || scope || expiry || byIssuer;
        m_reset->setEnabled(filtered);
        m_showResults->setText(text("Show results (%1)").arg(count));
        m_noMatches = !count && filtered;
        auto title = text("%1 · %2").arg(m_scope->currentText()).arg(count);
        if (unloaded)
            title += text("\nNot counted: %1 machine IDs. Select an ID to load details.").arg(unloaded);
        m_count->setText(title);
        showDetails();
        updateActions();
    }

    void showDetails()
    {
        const auto *item = selectedItem();
        const bool machine = item && item->data(MachinePanel::MachineId).isValid();
        const auto cert = item ? item->data(MachinePanel::CertificateData).value<QSslCertificate>() : QSslCertificate();
        m_summary->setVisible(!cert.isNull());
        if (cert.isNull()) {
            m_subject->clear();
            m_issuedBy->clear();
            m_until->clear();
        }
        m_fingerprintLabel->setVisible(item);
        m_fingerprint->setVisible(item);
        m_technical->setVisible(!cert.isNull());
        m_details->setVisible(!cert.isNull() && m_technical->isChecked());
        if (!item) {
            m_title->setText(m_noMatches
                ? text("No matching certificates.") : text("Select a certificate to see its details."));
            m_kind->clear();
            m_fingerprint->clear();
            m_details->clear();
            return;
        }
        const auto id = item->data(machine ? MachinePanel::MachineId : MachinePanel::PersonalId).toString();
        m_fingerprint->setText(id);
        m_fingerprint->setCursorPosition(0);
        if (cert.isNull()) {
            m_title->setText(text("Machine certificate"));
            m_kind->setText(text("Loading public certificate details requires separate authorization. "
                                 "This catalog does not change system trust."));
            m_details->clear();
            return;
        }
        const auto owner = name(cert.subjectDisplayName());
        const auto issuer = name(cert.issuerDisplayName());
        m_title->setText(owner);
        auto kind = machine ? text("Machine certificate") : text("Personal certificate");
        const auto now = QDateTime::currentDateTimeUtc();
        if (cert.expiryDate().isValid() && cert.expiryDate() < now)
            kind = text("%1 · Expired").arg(kind);
        else if (cert.effectiveDate().isValid() && cert.effectiveDate() > now)
            kind = text("%1 · Not yet valid").arg(kind);
        m_kind->setText(text("%1\nCertificate trust is not evaluated.").arg(kind));
        m_subject->setText(owner);
        m_issuedBy->setText(issuer);
        m_until->setText(displayDate(cert.expiryDate()));
        auto details = text("Serial number: %1\nValid from: %2\nCertificate ID: %3")
            .arg(QString::fromLatin1(cert.serialNumber()), displayDate(cert.effectiveDate()), id);
        if (machine) {
            m_details->setPlainText(details);
            return;
        }
        const auto format = supports(QLatin1StringView("sign"))
            ? signatureFormat(cert.publicKey().algorithm()) : text("Signing is unavailable");
        m_details->setPlainText(details + text("\nSigning format: %1").arg(
            format.isEmpty() ? text("Unsupported public key type") : format));
    }

    void clearSnapshot()
    {
        ++m_generation;
        m_owner.clear();
        m_implemented.clear();
        for (int i = m_list->count() - 1; i >= 0; --i) {
            if (m_list->item(i)->data(MachinePanel::PersonalId).isValid())
                delete m_list->takeItem(i);
        }
        rebuildFilters();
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
        const auto selected = selection();
        if (preferredId.isEmpty() && selected)
            preferredId = selected->id;
        clearSnapshot();
        if (selected)
            m_list->setCurrentItem(nullptr, QItemSelectionModel::Clear);
        m_preferredId = preferredId;
        const auto status = [this, statusFormat](const QString &message, bool busy = false) {
            setStatus(statusFormat.isEmpty() ? message : statusFormat.arg(message), busy);
        };
        if (!m_bus.isConnected()) {
            status(text("The desktop session bus is unavailable."));
            return;
        }
        status(text("Checking personal certificate capabilities…"), true);
        SferaUi::resolveOwner(this, m_bus, QString::fromLatin1(Service), true,
            [this, generation = m_generation, status, reconcile = statusFormat.isEmpty()](const QString &owner) {
                if (generation != m_generation)
                    return;
                if (owner.isEmpty()) {
                    status(text("The Sfera certificate service is unavailable."));
                    return;
                }
                discover(owner, status, reconcile);
            });
    }

    template<typename Status>
    void discover(const QString &owner, Status status, bool reconcile)
    {
        call<QVariantMap>(m_bus, owner, QStringLiteral("GetCapabilities"), {},
            [this, owner, status, reconcile](const auto &reply) {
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
                loadCertificates(status, reconcile);
            });
    }

    template<typename Status>
    void loadCertificates(Status status, bool reconcile)
    {
        auto *watcher = request(m_bus, m_owner, QStringLiteral("List"), {}, ReplyMode::Default);
        connect(watcher, &QDBusPendingCallWatcher::finished, this,
            [this, generation = m_generation, watcher, status, reconcile] {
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
                int row = 0;
                for (const auto &der : certificates) {
                    const QSslCertificate cert(der, QSsl::Der);
                    if (cert.isNull()) {
                        ++unreadable;
                        continue;
                    }
                    auto *item = new QListWidgetItem;
                    item->setData(MachinePanel::PersonalId, SferaUi::credentialId(der));
                    item->setData(MachinePanel::CertificateData, QVariant::fromValue(cert));
                    m_list->insertItem(row++, item);
                }
                rebuildFilters(std::exchange(m_preferredId, QString{}));
                if (reconcile && unreadable == 0)
                    m_outcomeUnknown = false;
                if (unreadable != 0)
                    status(text("Some certificate records could not be read."));
                else if (certificates.isEmpty())
                    status(text("No personal certificates."));
                else
                    status(text("Personal certificates loaded."));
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
        if (const auto selected = selection()) {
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
        const auto selected = selection();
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
        const auto selected = selection();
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
        const auto selected = selection();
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
    MachinePanel *m_machine;
    QString m_preferredId;
    QListWidget *m_list;
    QLineEdit *m_search;
    QComboBox *m_scope;
    QComboBox *m_expiry;
    QComboBox *m_issuer;
    QPushButton *m_reset;
    QPushButton *m_showResults;
    QLabel *m_count;
    bool m_noMatches = false;
    QLabel *m_title;
    QLabel *m_kind;
    QWidget *m_summary;
    QLabel *m_subject;
    QLabel *m_issuedBy;
    QLabel *m_until;
    QLabel *m_fingerprintLabel;
    QLineEdit *m_fingerprint;
    QToolButton *m_technical;
    QLabel *m_deleteNote;
    QPushButton *m_compare;
    QAction *m_import;
    QPushButton *m_refresh;
    QPushButton *m_sign;
    QPushButton *m_export;
    QPushButton *m_delete;
    QPushButton *m_cancel;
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
    friend class TrustPanelTest;
public:
    explicit TrustPanel(QWidget *parent) : QWidget(parent)
    {
        auto *layout = new QVBoxLayout(this);
        auto *browser = new Browser(this);
        layout->addWidget(browser, 1);
        auto *tools = new QHBoxLayout;
        m_search = searchBox(this, text("Search authorities…"));
        m_search->setObjectName(QStringLiteral("trustSearch"));
        tools->addWidget(m_search, 1);
        m_refresh = new QPushButton(QIcon::fromTheme(QStringLiteral("view-refresh")), text("&Refresh"), this);
        m_refresh->setEnabled(false);
        tools->addWidget(m_refresh);
        browser->list->addLayout(tools);

        auto *managed = heading(this);
        managed->setText(text("Managed by Niti"));
        browser->list->addWidget(managed);
        m_managedStatus = plainLabel(this);
        browser->list->addWidget(m_managedStatus);
        m_candidates = new QTableWidget(0, 5, this);
        m_candidates->setObjectName(QStringLiteral("managedTrust"));
        m_candidates->setAccessibleName(text("Niti-managed certificate authorities"));
        m_candidates->setHorizontalHeaderLabels({text("Subject"), text("Issuer"), text("CA source"),
                                                 text("Niti-managed anchor"), text("Credential ID")});
        m_candidates->horizontalHeader()->hide();
        m_candidates->horizontalHeader()->setSectionResizeMode(0, QHeaderView::Stretch);
        m_candidates->horizontalHeader()->setSectionResizeMode(3, QHeaderView::ResizeToContents);
        m_candidates->hideColumn(1);
        m_candidates->hideColumn(2);
        m_candidates->hideColumn(4);
        m_candidates->verticalHeader()->hide();
        m_candidates->verticalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);
        m_candidates->setShowGrid(false);
        m_candidates->setEditTriggers(QAbstractItemView::NoEditTriggers);
        m_candidates->setSelectionBehavior(QAbstractItemView::SelectRows);
        m_candidates->setSelectionMode(QAbstractItemView::SingleSelection);
        m_candidates->setWordWrap(false);
        browser->list->addWidget(m_candidates, 1);

        auto *system = heading(this);
        system->setText(text("System authorities · Read only"));
        browser->list->addWidget(system);
        m_systemStatus = plainLabel(this);
        browser->list->addWidget(m_systemStatus);
        m_anchors = new QListWidget(this);
        m_anchors->setObjectName(QStringLiteral("systemTrust"));
        m_anchors->setAccessibleName(text("System trust anchors · Read only"));
        m_anchors->setEditTriggers(QAbstractItemView::NoEditTriggers);
        m_anchors->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
        browser->list->addWidget(m_anchors, 1);

        m_title = heading(this);
        browser->details->addWidget(m_title);
        m_state = plainLabel(this);
        browser->details->addWidget(m_state);
        m_summary = new QWidget(this);
        auto *form = new QFormLayout(m_summary);
        form->setContentsMargins(0, 0, 0, 0);
        form->setRowWrapPolicy(QFormLayout::WrapLongRows);
        m_issuer = detailField(form, text("Issuer:"));
        m_source = detailField(form, text("CA source:"));
        form->addRow(text("Scope:"), plainLabel(m_summary, text("All users of this computer")));
        form->addRow(text("Management:"), plainLabel(m_summary, text("Through Niti")));
        auto *disclosure = new QToolButton(m_summary);
        disclosure->setObjectName(QStringLiteral("trustIdDisclosure"));
        disclosure->setText(text("Certificate &ID"));
        disclosure->setToolButtonStyle(Qt::ToolButtonTextBesideIcon);
        disclosure->setCheckable(true);
        disclosure->setAutoRaise(true);
        disclosure->setArrowType(Qt::RightArrow);
        form->addRow(disclosure);
        m_id = new QLineEdit(m_summary);
        m_id->setObjectName(QStringLiteral("trustCertificateId"));
        m_id->setReadOnly(true);
        m_id->setAccessibleName(text("Certificate ID"));
        m_id->hide();
        form->addRow(m_id);
        connect(disclosure, &QToolButton::toggled, this, [this, disclosure](bool open) {
            disclosure->setArrowType(open ? Qt::DownArrow : Qt::RightArrow);
            m_id->setVisible(open);
        });
        browser->details->addWidget(m_summary);
        browser->details->addWidget(plainLabel(this, text("This list does not show which certificates applications trust.")));
        browser->details->addStretch();
        m_add = new QPushButton(QIcon::fromTheme(QStringLiteral("list-add")), text("&Add Trust via Niti…"), this);
        m_remove = new QPushButton(QIcon::fromTheme(QStringLiteral("list-remove")), text("Re&move Trust via Niti…"), this);
        browser->details->addWidget(m_add, 0, Qt::AlignLeft);
        browser->details->addWidget(m_remove, 0, Qt::AlignLeft);
        m_impact = plainLabel(this, text("Changes through Niti affect all users of this computer."));
        browser->details->addWidget(m_impact);
        m_writeStatus = plainLabel(this);
        layout->addWidget(m_writeStatus);

        connect(m_refresh, &QPushButton::clicked, this, [this] { refresh(Refresh::Explicit); });
        connect(m_candidates, &QTableWidget::itemSelectionChanged, this, [this] {
            if (!m_candidates->selectedItems().isEmpty())
                m_anchors->clearSelection();
            updateActions();
        });
        connect(m_anchors, &QListWidget::itemSelectionChanged, this, [this] {
            if (!m_anchors->selectedItems().isEmpty())
                m_candidates->clearSelection();
            updateActions();
        });
        connect(m_search, &QLineEdit::textChanged, this, &TrustPanel::applyFilter);
        connect(m_add, &QPushButton::clicked, this, [this] { confirmTrust(true); });
        connect(m_remove, &QPushButton::clicked, this, [this] { confirmTrust(false); });
        updateActions();
    }

    void activate()
    {
        if (m_client)
            return;
        const auto bus = QDBusConnection::systemBus();
        m_client = new TrustClient(bus, this, [this](bool available) {
            m_writerUnavailable = false;
            refresh(available ? Refresh::Automatic : Refresh::Offline);
        });
        refresh(Refresh::Automatic);
    }

private:
    enum class Refresh { Automatic, Explicit, Offline };

    void applyFilter()
    {
        const auto query = m_search->text().trimmed();
        bool found = false;
        for (int row = 0; row < m_rows.size(); ++row) {
            const auto &candidate = m_rows.at(row);
            const bool visible = candidate.subject.contains(query, Qt::CaseInsensitive)
                || candidate.issuer.contains(query, Qt::CaseInsensitive);
            if (!visible && m_candidates->item(row, 0)->isSelected())
                m_candidates->clearSelection();
            m_candidates->setRowHidden(row, !visible);
            found |= visible;
        }
        for (int row = 0; row < m_anchors->count(); ++row) {
            auto *item = m_anchors->item(row);
            const bool visible = item->text().contains(query, Qt::CaseInsensitive);
            if (!visible && item->isSelected())
                m_anchors->clearSelection();
            item->setHidden(!visible);
            found |= visible;
        }
        m_noMatches = !found && !query.isEmpty() && (!m_rows.isEmpty() || m_anchors->count());
        updateActions();
    }

    void refresh(Refresh reason)
    {
        const auto generation = ++m_refreshGeneration;
        if (m_confirmation)
            std::exchange(m_confirmation, nullptr)->reject();
        m_snapshot = 0;
        m_noMatches = false;
        m_pendingSnapshots = reason == Refresh::Offline ? 0 : 2;
        m_anchors->clear();
        m_candidates->setRowCount(0);
        m_rows.clear();
        updateActions();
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
                for (const auto &label : labels) {
                    auto *item = new QListWidgetItem(label.isEmpty() ? text("(Unnamed trust anchor)") : label);
                    item->setIcon(QIcon::fromTheme(QStringLiteral("object-locked")));
                    m_anchors->addItem(item);
                }
                m_systemStatus->clear();
                applyFilter();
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
                    auto *authority = new QTableWidgetItem(candidate.subject.isEmpty()
                        ? text("(Unnamed authority)") : candidate.subject);
                    authority->setIcon(QIcon::fromTheme(QStringLiteral("application-certificate")));
                    m_candidates->setItem(row, 0, authority);
                    m_candidates->setItem(row, 1, new QTableWidgetItem(candidate.issuer));
                    m_candidates->setItem(row, 2, new QTableWidgetItem(
                        candidate.sourceAvailable ? text("Verified source available") : text("Verified source unavailable")));
                    m_candidates->setItem(row, 3, new QTableWidgetItem(
                        candidate.managedAnchor ? text("Via Niti\nSystem-wide") : text("Not added\nvia Niti")));
                    m_candidates->setItem(row, 4, new QTableWidgetItem(candidate.credentialId));
                    ++row;
                }
                m_managedStatus->clear();
                applyFilter();
            }
            finishSnapshot();
        });
    }

    void finishSnapshot()
    {
        if (--m_pendingSnapshots == 0)
            updateActions();
    }

    const ManagedTrustCandidate *displayedCandidate() const
    {
        const auto selection = m_candidates->selectionModel()->selectedRows();
        if (selection.size() != 1 || !m_anchors->selectedItems().isEmpty())
            return nullptr;
        const auto index = selection.first().row();
        return index < m_rows.size() && !m_candidates->isRowHidden(index) ? &m_rows.at(index) : nullptr;
    }

    const ManagedTrustCandidate *selectedCandidate() const
    {
        if (!m_snapshot || m_snapshot != m_client->snapshot() || m_pendingSnapshots || m_confirmation
            || m_writing || m_outcomeUnknown || m_writerUnavailable)
            return nullptr;
        return displayedCandidate();
    }

    void updateActions()
    {
        m_refresh->setEnabled(m_client && !m_pendingSnapshots && !m_confirmation && !m_writing);
        const auto *candidate = displayedCandidate();
        m_summary->setVisible(candidate);
        if (!candidate) {
            m_issuer->clear();
            m_source->clear();
            m_id->clear();
        }
        if (candidate) {
            m_title->setText(candidate->subject.isEmpty() ? text("(Unnamed authority)") : candidate->subject);
            m_state->setText(candidate->managedAnchor
                ? text("Last refresh: added to system trust through Niti.") : text("Last refresh: not added through Niti."));
            m_issuer->setText(candidate->issuer.isEmpty() ? text("Unknown") : candidate->issuer);
            m_source->setText(candidate->sourceAvailable
                ? text("Verified source available") : text("Verified source unavailable"));
            m_id->setText(candidate->credentialId);
            m_id->setCursorPosition(0);
        } else if (!m_anchors->selectedItems().isEmpty()) {
            m_title->setText(m_anchors->selectedItems().first()->text());
            m_state->setText(text("System trust anchor · Read only. Only the label is available."));
        } else {
            m_title->setText(m_noMatches ? text("No matching authorities.") : text("Select a certificate authority."));
            m_state->clear();
        }
        const auto *row = selectedCandidate();
        m_add->setVisible(candidate && !candidate->managedAnchor && candidate->sourceAvailable);
        m_remove->setVisible(candidate && candidate->managedAnchor);
        m_impact->setVisible(candidate && (candidate->managedAnchor || candidate->sourceAvailable));
        m_add->setEnabled(row && !row->managedAnchor && row->sourceAvailable);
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
    QLineEdit *m_search;
    bool m_noMatches = false;
    QLabel *m_title;
    QLabel *m_state;
    QWidget *m_summary;
    QLabel *m_issuer;
    QLabel *m_source;
    QLineEdit *m_id;
    QLabel *m_impact;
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
        tabs->addTab(new Panel(tabs), text("Certificates"));
        auto *trust = new TrustPanel(tabs);
        tabs->addTab(trust, text("Trust"));
        connect(tabs, &QTabWidget::currentChanged, trust, [tabs, trust](int) {
            if (tabs->currentWidget() == trust)
                trust->activate();
        });
        layout->addWidget(tabs);
    }
};

K_PLUGIN_CLASS_WITH_JSON(SferaKCM, "kcm_sfera.json")
#include "client.moc"
