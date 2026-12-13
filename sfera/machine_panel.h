#pragma once

#include "client_input.h"
#include "machine_client.h"

#include <QAccessible>
#include <QDBusConnection>
#include <QDBusMessage>
#include <QDBusPendingCallWatcher>
#include <QDBusPendingReply>
#include <QDBusServiceWatcher>
#include <QDBusUnixFileDescriptor>
#include <QFileDialog>
#include <QHBoxLayout>
#include <QLabel>
#include <QListWidget>
#include <QMessageBox>
#include <QPushButton>
#include <QStringList>
#include <QVBoxLayout>
#include <QWidget>
#include <utility>

namespace SferaUi {

class MachinePanel : public QWidget {
public:
    explicit MachinePanel(QWidget *parent) : QWidget(parent)
    {
        auto *layout = new QVBoxLayout(this);
        auto *description = new QLabel(
            text("Manage public certificates in the machine catalog. "
                 "This does not change system trust or personal certificates."), this);
        description->setWordWrap(true);
        layout->addWidget(description);

        auto *pages = new QHBoxLayout;
        m_first = new QPushButton(text("&First Page"), this);
        m_next = new QPushButton(text("&Next Page"), this);
        pages->addWidget(m_first);
        pages->addWidget(m_next);
        pages->addStretch();
        layout->addLayout(pages);

        m_ids = new QListWidget(this);
        m_ids->setAccessibleName(text("Machine certificate IDs"));
        m_ids->setEditTriggers(QAbstractItemView::NoEditTriggers);
        m_ids->setHorizontalScrollMode(QAbstractItemView::ScrollPerPixel);
        layout->addWidget(m_ids, 1);

        auto *actions = new QHBoxLayout;
        m_import = new QPushButton(text("&Import Certificate…"), this);
        m_delete = new QPushButton(text("&Delete Selected Certificate…"), this);
        actions->addWidget(m_import);
        actions->addWidget(m_delete);
        actions->addStretch();
        layout->addLayout(actions);

        m_status = new QLabel(this);
        m_status->setTextFormat(Qt::PlainText);
        m_status->setWordWrap(true);
        layout->addWidget(m_status);

        connect(m_first, &QPushButton::clicked, this, [this] { readPage({}, {}); });
        connect(m_next, &QPushButton::clicked, this, [this] { readPage(m_pageOwner, m_nextAfter); });
        connect(m_import, &QPushButton::clicked, this, [this] { chooseCertificate(); });
        connect(m_delete, &QPushButton::clicked, this, [this] { confirmDelete(); });
        connect(m_ids, &QListWidget::itemSelectionChanged, this, [this] { updateActions(); });
        setStatus(text("Use First Page to read the catalog. Reading requires separate authorization."));
    }

private:
    using Error = MachineClient::Error;
    enum class Phase { Idle, Reading, Choosing, Confirming, Writing };
    static constexpr int PageSize = 128;
    static constexpr auto ServiceName = "ru.medusa.sfera.MachineCertificates1";

    void connectClient()
    {
        if (m_client)
            return;
        const auto bus = QDBusConnection::systemBus();
        m_client = new MachineClient(bus, this);
        auto *watcher = new QDBusServiceWatcher(QString::fromLatin1(ServiceName), bus,
            QDBusServiceWatcher::WatchForOwnerChange, this);
        connect(watcher, &QDBusServiceWatcher::serviceOwnerChanged, this,
            [this](const QString &, const QString &oldOwner, const QString &) {
                // Acquiring an unowned name may be activation for the pending request.
                if (oldOwner.isEmpty())
                    return;
                const auto phase = m_phase;
                ++m_generation;
                if (phase != Phase::Choosing)
                    m_phase = Phase::Idle;
                invalidatePage();
                if (auto *confirmation = std::exchange(m_confirmation, nullptr))
                    confirmation->reject();
                if (phase == Phase::Writing) {
                    m_outcomeUnknown = true;
                    setStatus({});
                } else if (phase == Phase::Confirming) {
                    setStatus(text("The machine certificate service changed. No deletion request was sent. "
                                   "Use First Page to read the catalog again."));
                } else {
                    setStatus(text("The machine certificate service changed. Use First Page to read the catalog again."));
                }
            });
    }

    QString selectedId() const
    {
        const auto *item = m_ids->currentItem();
        return item && item->isSelected() ? item->text() : QString{};
    }

    void updateActions()
    {
        const bool idle = m_phase == Phase::Idle;
        m_first->setEnabled(idle);
        m_next->setEnabled(idle && !m_nextAfter.isEmpty());
        m_import->setEnabled(idle);
        m_delete->setEnabled(idle && !selectedId().isEmpty());
        m_ids->setEnabled(idle);
    }

    void setStatus(const QString &status)
    {
        if (m_outcomeUnknown) {
            auto message = text("The outcome of an earlier machine catalog change is unknown. "
                                "Use First Page to check the current catalog; reading requires separate authorization.");
            if (!status.isEmpty())
                message += u'\n' + status;
            m_status->setText(message);
        } else {
            m_status->setText(status);
        }
        updateActions();
        if (!m_status->isVisible())
            return;
#if QT_VERSION >= QT_VERSION_CHECK(6, 8, 0)
        QAccessibleAnnouncementEvent event(m_status, m_status->text());
#else
        QAccessibleEvent event(m_status, QAccessible::Alert);
#endif
        QAccessible::updateAccessibility(&event);
    }

    static QString errorStatus(Error error)
    {
        switch (error) {
        case Error::Denied: return text("Authorization was denied for this machine catalog operation.");
        case Error::InvalidInput: return text("The machine certificate service rejected the request.");
        case Error::InvalidCertificate: return text("Select a file containing exactly one public X.509 certificate in PEM or DER format.");
        case Error::NotFound: return text("That certificate is no longer in the machine catalog. Use First Page to read the catalog again.");
        case Error::StorageUnavailable: return text("The machine certificate catalog storage is unavailable.");
        case Error::Unavailable: return text("The machine certificate service is unavailable.");
        case Error::Failed: return text("The machine catalog operation failed.");
        case Error::None:
        case Error::OutcomeUnknown:
            return {};
        }
        return {};
    }

    void invalidatePage()
    {
        m_nextAfter.clear();
        m_pageOwner.clear();
        m_ids->clear();
    }

    template<typename Done>
    void resolveServiceOwner(Done done)
    {
        auto message = QDBusMessage::createMethodCall(QStringLiteral("org.freedesktop.DBus"),
            QStringLiteral("/org/freedesktop/DBus"), QStringLiteral("org.freedesktop.DBus"),
            QStringLiteral("GetNameOwner"));
        message << QString::fromLatin1(ServiceName);
        auto *watcher = new QDBusPendingCallWatcher(QDBusConnection::systemBus().asyncCall(message), this);
        connect(watcher, &QDBusPendingCallWatcher::finished, this, [watcher, done = std::move(done)] {
            const QDBusPendingReply<QString> reply(*watcher);
            watcher->deleteLater();
            done(reply.isError() ? QString{} : reply.value());
        });
    }

    void readPage(QString owner, QString after)
    {
        connectClient();
        m_phase = Phase::Reading;
        invalidatePage();
        setStatus(text("Waiting for machine catalog read authorization and results…"));
        m_client->list(owner, after, PageSize,
            [this, generation = m_generation, after](Error error, QStringList ids, QString sender) {
                if (generation != m_generation)
                    return;
                m_phase = Phase::Idle;
                if (error != Error::None) {
                    setStatus(errorStatus(error));
                    return;
                }
                m_outcomeUnknown = false;
                m_pageOwner = std::move(sender);
                if (ids.isEmpty()) {
                    setStatus(after.isEmpty() ? text("The machine certificate catalog is empty.")
                                              : text("There are no more machine certificates."));
                    return;
                }
                m_ids->addItems(ids);
                if (ids.size() == PageSize)
                    m_nextAfter = ids.constLast();
                setStatus(text("Select a machine certificate ID to delete it."));
            });
    }

    void chooseCertificate()
    {
        m_phase = Phase::Choosing;
        updateActions();
        auto *dialog = new QFileDialog(this, text("Import Machine Certificate"));
        dialog->setOption(QFileDialog::DontUseNativeDialog);
        dialog->setFileMode(QFileDialog::ExistingFile);
        dialog->setNameFilter(text("X.509 certificates (*.pem *.der *.crt *.cer);;All files (*)"));
        connect(dialog, &QDialog::finished, this, [this, dialog](int result) {
            dialog->deleteLater();
            if (result != QDialog::Accepted) {
                m_phase = Phase::Idle;
                updateActions();
                return;
            }
            QString error;
            const auto fd = openInput(dialog->selectedFiles().value(0), error);
            if (!fd) {
                m_phase = Phase::Idle;
                setStatus(error);
                return;
            }
            connectClient();
            m_phase = Phase::Writing;
            setStatus(text("Waiting for machine certificate import authorization and result…"));
            m_client->importCertificate(QDBusUnixFileDescriptor(fd->get()),
                [this, generation = m_generation](Error error, QString id) {
                    if (generation == m_generation)
                        finishWrite(error, text("Machine certificate imported: %1. Use First Page to read the catalog again.").arg(id));
                });
        });
        dialog->open();
    }

    void confirmDelete()
    {
        const auto id = selectedId();
        if (id.isEmpty())
            return;
        auto *dialog = new QMessageBox(QMessageBox::Warning, text("Delete Machine Certificate"),
            text("Delete this public certificate from the machine catalog?\n\n%1\n\n"
                 "This does not change system trust or personal certificates.").arg(id),
            QMessageBox::Cancel, this);
        dialog->setTextFormat(Qt::PlainText);
        auto *remove = dialog->addButton(text("&Delete"), QMessageBox::DestructiveRole);
        dialog->setDefaultButton(QMessageBox::Cancel);
        dialog->setEscapeButton(QMessageBox::Cancel);
        m_confirmation = dialog;
        m_phase = Phase::Confirming;
        updateActions();
        connect(dialog, &QDialog::finished, this, [this, dialog, remove, id, generation = m_generation](int) {
            dialog->deleteLater();
            if (generation != m_generation)
                return;
            m_confirmation = nullptr;
            if (dialog->clickedButton() != remove) {
                m_phase = Phase::Idle;
                updateActions();
                return;
            }
            setStatus(text("Checking the machine certificate service before deletion…"));
            resolveServiceOwner([this, id, generation, expectedOwner = m_pageOwner](const QString &owner) {
                if (generation != m_generation)
                    return;
                if (owner.isEmpty() || owner != expectedOwner) {
                    m_phase = Phase::Idle;
                    invalidatePage();
                    setStatus(text("The machine certificate service changed or is unavailable. "
                                   "No deletion request was sent. Use First Page to read the catalog again."));
                    return;
                }
                m_phase = Phase::Writing;
                setStatus(text("Waiting for machine certificate deletion authorization and result…"));
                m_client->remove(owner, id, [this, generation](Error error) {
                    if (generation == m_generation)
                        finishWrite(error, text("Machine certificate deleted. Use First Page to read the catalog again."));
                });
            });
        });
        dialog->open();
    }

    void finishWrite(Error error, const QString &success)
    {
        m_phase = Phase::Idle;
        m_outcomeUnknown = m_outcomeUnknown || error == Error::OutcomeUnknown;
        if (error == Error::None || m_outcomeUnknown || error == Error::NotFound || error == Error::Unavailable)
            invalidatePage();
        setStatus(error == Error::None ? success : errorStatus(error));
    }

    MachineClient *m_client = nullptr;
    QListWidget *m_ids;
    QPushButton *m_first;
    QPushButton *m_next;
    QPushButton *m_import;
    QPushButton *m_delete;
    QLabel *m_status;
    QMessageBox *m_confirmation = nullptr;
    QString m_nextAfter;
    QString m_pageOwner;
    quint64 m_generation = 0;
    Phase m_phase = Phase::Idle;
    bool m_outcomeUnknown = false;
};

} // namespace SferaUi

using SferaUi::MachinePanel;
