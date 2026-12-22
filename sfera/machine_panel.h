#pragma once

#include "client_input.h"
#include "machine_client.h"

#include <QAccessible>
#include <QAction>
#include <QCryptographicHash>
#include <QDBusConnection>
#include <QDBusServiceWatcher>
#include <QDBusUnixFileDescriptor>
#include <QFileDialog>
#include <QHBoxLayout>
#include <QIcon>
#include <QLabel>
#include <QListWidget>
#include <QMenu>
#include <QMessageBox>
#include <QPushButton>
#include <QSslCertificate>
#include <QStringList>
#include <QVBoxLayout>
#include <QWidget>
#include <functional>
#include <utility>

namespace SferaUi {

inline QString credentialId(const QByteArray &der)
{
    return QStringLiteral("sha256:") +
        QString::fromLatin1(QCryptographicHash::hash(der, QCryptographicHash::Sha256).toHex());
}

class MachinePanel : public QWidget {
public:
    enum ItemRole { MachineId = Qt::UserRole, CertificateData, PersonalId };

    explicit MachinePanel(QWidget *parent, QAction *personalImport = nullptr) : QWidget(parent)
    {
        auto *layout = new QVBoxLayout(this);
        layout->setContentsMargins(0, 0, 0, 0);

        m_ids = new QListWidget(this);
        m_ids->setObjectName(QStringLiteral("certificateList"));
        m_ids->setAccessibleName(text("Certificates"));
        m_ids->setEditTriggers(QAbstractItemView::NoEditTriggers);
        m_ids->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
        m_ids->setTextElideMode(Qt::ElideRight);
        m_ids->setSelectionMode(QAbstractItemView::SingleSelection);
        layout->addWidget(m_ids, 1);


        m_delete = new QPushButton(text("&Delete Selected Certificate…"), this);
        layout->addWidget(m_delete);

        m_status = new QLabel(this);
        m_status->setTextFormat(Qt::PlainText);
        m_status->setWordWrap(true);
        layout->addWidget(m_status);

        auto *importButton = new QPushButton(QIcon::fromTheme(QStringLiteral("document-import")), text("&Import…"), this);
        importButton->setObjectName(QStringLiteral("certificateImport"));
        auto *menu = new QMenu(importButton);
        if (personalImport)
            menu->addAction(personalImport);
        m_import = menu->addAction(QIcon::fromTheme(QStringLiteral("computer")),
                                   text("&Machine · Public certificate…"));
        m_import->setObjectName(QStringLiteral("machineImport"));
        importButton->setMenu(menu);
        layout->addWidget(importButton);

        connect(m_import, &QAction::triggered, this, [this] { chooseCertificate(); });
        connect(m_delete, &QPushButton::clicked, this, [this] { confirmDelete(); });
        connect(m_ids, &QListWidget::itemSelectionChanged, this, [this] { updateActions(); });
        setStatus(text("Reading the machine certificate catalog…"));
        QMetaObject::invokeMethod(this, [this] { readAll(); }, Qt::QueuedConnection);
    }

    QListWidget *list() const { return m_ids; }
    QPushButton *deleteButton() const { return m_delete; }
    std::function<void()> catalogChanged;

private:
    using Error = MachineClient::Error;
    enum class Phase { Idle, Reading, Choosing, ResolvingImport, Confirming, Writing };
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
                delete m_client;
                m_client = new MachineClient(QDBusConnection::systemBus(), this);
                if (phase != Phase::Choosing)
                    m_phase = Phase::Idle;
                invalidatePage();
                if (auto *confirmation = std::exchange(m_confirmation, nullptr))
                    confirmation->reject();
                if (phase == Phase::Writing)
                    m_outcomeUnknown = true;
                readAll(phase == Phase::Writing
                            ? text("The machine certificate service changed during a change. The outcome is unknown.")
                      : phase == Phase::Confirming
                            ? text("The machine certificate service changed. No deletion request was sent.")
                            : QString{});
            });
    }

    QString selectedId() const
    {
        const auto *item = m_ids->currentItem();
        return item && item->isSelected() && !item->isHidden() ? item->data(MachineId).toString() : QString{};
    }

    void updateActions()
    {
        const bool idle = m_phase == Phase::Idle;
        m_import->setEnabled(idle);
        const bool selected = !selectedId().isEmpty();
        m_delete->setVisible(selected);
        m_delete->setEnabled(idle && selected);
    }

    void setStatus(const QString &status)
    {
        if (m_outcomeUnknown) {
            auto message = text("The outcome of an earlier machine catalog change is unknown. "
                                "The catalog is read again to show the current state.");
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
        case Error::NotFound: return text("That certificate is no longer in the machine catalog. The catalog is read again.");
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
        m_pageOwner.clear();
        for (int i = m_ids->count() - 1; i >= 0; --i) {
            if (m_ids->item(i)->data(MachineId).isValid())
                delete m_ids->takeItem(i);
        }
        if (catalogChanged)
            catalogChanged();
    }

    void readAll(const QString &note = {})
    {
        connectClient();
        ++m_generation;
        m_phase = Phase::Reading;
        invalidatePage();
        setStatus(text("Reading the machine certificate catalog…"));
        readNextPage({}, note);
    }

    void readNextPage(const QString &after, const QString &note)
    {
        m_client->list(m_pageOwner, after, PageSize,
            [this, generation = m_generation, after, note](Error error, QStringList ids, QString sender) {
                if (generation != m_generation)
                    return;
                if (error != Error::None) {
                    m_phase = Phase::Idle;
                    setStatus(compose(note, errorStatus(error)));
                    return;
                }
                m_outcomeUnknown = false;
                m_pageOwner = std::move(sender);
                for (const auto &id : ids) {
                    auto *item = new QListWidgetItem(id);
                    item->setData(MachineId, id);
                    m_ids->addItem(item);
                }
                if (ids.size() == PageSize && ids.constLast() != after) {
                    readNextPage(ids.constLast(), note);
                    return;
                }
                m_phase = Phase::Idle;
                if (catalogChanged)
                    catalogChanged();
                if (m_ids->count() == 0) {
                    setStatus(compose(note, text("The machine certificate catalog is empty.")));
                    return;
                }
                loadDetails(0, note);
            });
    }

    void loadDetails(int row, const QString &note)
    {
        if (row >= m_ids->count()) {
            if (catalogChanged)
                catalogChanged();
            setStatus(compose(note, text("Machine certificate details loaded.")));
            return;
        }
        auto *item = m_ids->item(row);
        const auto id = item->data(MachineId).toString();
        if (item->data(CertificateData).isValid()) {
            loadDetails(row + 1, note);
            return;
        }
        m_client->get(m_pageOwner, id, [this, id, row, note, generation = m_generation](Error error, const QByteArray &der) {
            if (generation != m_generation)
                return;
            if (error == Error::Denied) {
                m_phase = Phase::Idle;
                setStatus(compose(note, errorStatus(error)));
                return;
            }
            if (error == Error::None) {
                const QSslCertificate certificate(der, QSsl::Der);
                if (!certificate.isNull() && certificate.toDer() == der && credentialId(der) == id) {
                    for (int i = 0; i < m_ids->count(); ++i) {
                        auto *candidate = m_ids->item(i);
                        if (candidate->data(MachineId).toString() == id) {
                            candidate->setData(CertificateData, QVariant::fromValue(certificate));
                            break;
                        }
                    }
                }
            }
            loadDetails(row + 1, note);
        });
    }

    static QString compose(const QString &note, const QString &message)
    {
        return note.isEmpty() ? message : note + u'\n' + message;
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
            m_phase = Phase::ResolvingImport;
            setStatus(text("Waiting for machine certificate import authorization and result…"));
            m_client->importCertificate(QDBusUnixFileDescriptor(fd->get()),
                [this, generation = m_generation](Error error, QString id) {
                    if (generation == m_generation)
                        finishWrite(error, text("Machine certificate imported: %1.").arg(id));
                }, [this] { m_phase = Phase::Writing; });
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
            m_client->resolveOwner(false, [this, id, generation, expectedOwner = m_pageOwner](const QString &owner) {
                if (generation != m_generation)
                    return;
                if (owner.isEmpty() || owner != expectedOwner) {
                    m_phase = Phase::Idle;
                    readAll(text("The machine certificate service changed or is unavailable. No deletion request was sent."));
                    return;
                }
                m_phase = Phase::Writing;
                setStatus(text("Waiting for machine certificate deletion authorization and result…"));
                m_client->remove(owner, id, [this, generation](Error error) {
                    if (generation == m_generation)
                        finishWrite(error, text("Machine certificate deleted."));
                });
            });
        });
        dialog->open();
    }

    void finishWrite(Error error, const QString &success)
    {
        m_phase = Phase::Idle;
        m_outcomeUnknown = m_outcomeUnknown || error == Error::OutcomeUnknown;
        if (error == Error::None || m_outcomeUnknown || error == Error::NotFound || error == Error::Unavailable) {
            readAll(error == Error::None ? success : errorStatus(error));
            return;
        }
        setStatus(errorStatus(error));
    }

    MachineClient *m_client = nullptr;
    QListWidget *m_ids;
    QAction *m_import;
    QPushButton *m_delete;
    QLabel *m_status;
    QMessageBox *m_confirmation = nullptr;
    QString m_pageOwner;
    quint64 m_generation = 0;
    Phase m_phase = Phase::Idle;
    bool m_outcomeUnknown = false;
};

} // namespace SferaUi

using SferaUi::MachinePanel;
