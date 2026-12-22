#pragma once

#include "machine_panel.h"
#include "machine_test_bus.h"

#include <QApplication>

namespace {
bool validMachinePanelEnvironment()
{
    return !privateAddress().isEmpty() && qgetenv("QT_QPA_PLATFORM") == "offscreen"
        && qEnvironmentVariable("DBUS_SESSION_BUS_ADDRESS")
            == "unix:path=" + qEnvironmentVariable("SFERA_MACHINE_TEST_DIR") + "/no-session-bus";
}

QString clientPemPath()
{
    return QStringLiteral(SFERA_TEST_FIXTURES "/client.pem");
}

class Tab : public MachinePanel {
public:
    Tab() : MachinePanel(nullptr)
    {
        show();
    }

    QPushButton *button(const QString &caption) const
    {
        for (auto *candidate : findChildren<QPushButton *>()) {
            if (candidate->text() == caption)
                return candidate;
        }
        return nullptr;
    }

    bool shows(const QString &fragment) const
    {
        for (auto *label : findChildren<QLabel *>()) {
            if (label->isVisible() && label->text().contains(fragment, Qt::CaseInsensitive))
                return true;
        }
        return false;
    }

    bool chooseFile(bool accept)
    {
        if (!importMachine || !importMachine->isEnabled())
            return false;
        importMachine->trigger();
        auto *dialog = qobject_cast<QFileDialog *>(QApplication::activeModalWidget());
        if (!dialog)
            return false;
        dialog->setFocus();
        dialog->selectFile(clientPemPath());
        if (dialog->selectedFiles() != QStringList{clientPemPath()})
            return false;
        if (accept)
            static_cast<QDialog *>(dialog)->accept();
        else
            dialog->reject();
        return !dialog->isVisible();
    }

    QMessageBox *askToDelete()
    {
        remove->click();
        return qobject_cast<QMessageBox *>(QApplication::activeModalWidget());
    }

    bool confirmDeletion(const QString &expectedId)
    {
        auto *box = askToDelete();
        if (!box || !box->text().contains(expectedId))
            return false;
        for (auto *choice : box->buttons()) {
            if (box->buttonRole(choice) == QMessageBox::DestructiveRole) {
                choice->click();
                return true;
            }
        }
        return false;
    }

    QListWidget *ids = findChild<QListWidget *>(QStringLiteral("certificateList"));
    QPushButton *first = findChild<QPushButton *>(QStringLiteral("machineFirst"));
    QPushButton *next = findChild<QPushButton *>(QStringLiteral("machineNext"));
    QPushButton *load = findChild<QPushButton *>(QStringLiteral("machineLoad"));
    QPushButton *importButton = findChild<QPushButton *>(QStringLiteral("certificateImport"));
    QAction *importMachine = findChild<QAction *>(QStringLiteral("machineImport"));
    QPushButton *remove = button("&Delete Selected Certificate…");
};
}
