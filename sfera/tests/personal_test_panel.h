#pragma once

#include "client.cpp"
#include "personal_test_bus.h"

#include <QApplication>
#include <QTest>

namespace {
class PersonalTab : public Panel {
public:
    PersonalTab() : Panel(nullptr) { show(); }

    QPushButton *button(const QString &caption) const
    {
        for (auto *candidate : findChildren<QPushButton *>(QString(), Qt::FindDirectChildrenOnly)) {
            if (candidate->text() == caption)
                return candidate;
        }
        return nullptr;
    }

    bool shows(const QString &fragment) const
    {
        for (auto *label : findChildren<QLabel *>(QString(), Qt::FindDirectChildrenOnly)) {
            if (label->isVisible() && label->text().contains(fragment))
                return true;
        }
        return false;
    }

    bool choose(const QString &name)
    {
        auto *dialog = qobject_cast<QFileDialog *>(QApplication::activeModalWidget());
        if (!dialog)
            return false;
        const auto path = QDir::current().absoluteFilePath(name);
        dialog->setFocus();
        dialog->selectFile(path);
        if (dialog->selectedFiles() != QStringList{path})
            return false;
        static_cast<QDialog *>(dialog)->accept();
        return !dialog->isVisible();
    }

    QDialogButtonBox *askPassword(const QString &name)
    {
        if (!add || !add->isEnabled())
            return nullptr;
        add->click();
        if (!choose(name))
            return nullptr;
        auto *dialog = qobject_cast<QDialog *>(QApplication::activeModalWidget());
        return dialog ? dialog->findChild<QDialogButtonBox *>() : nullptr;
    }

    bool submitImport(bool accept)
    {
        auto *buttons = askPassword("personal-empty.p12");
        if (!buttons)
            return false;
        buttons->button(accept ? QDialogButtonBox::Ok : QDialogButtonBox::Cancel)->click();
        return true;
    }

    bool submitDelete(bool confirm)
    {
        if (!remove || !remove->isEnabled())
            return false;
        remove->click();
        auto *box = qobject_cast<QMessageBox *>(QApplication::activeModalWidget());
        if (!box || (!expectedId().isEmpty() && !box->text().contains(expectedId())))
            return false;
        for (auto *choice : box->buttons()) {
            if (box->buttonRole(choice) == (confirm ? QMessageBox::DestructiveRole : QMessageBox::RejectRole)) {
                choice->click();
                return true;
            }
        }
        return false;
    }

    QString expectedId() const { return qEnvironmentVariable("SFERA_EXPECTED_ID"); }

    bool selected() const
    {
        return table->rowCount() == 1 && details->toPlainText().contains(expectedId());
    }

    QTableWidget *table = findChild<QTableWidget *>();
    QPlainTextEdit *details = findChild<QPlainTextEdit *>();
    QPushButton *refreshButton = button("&Refresh");
    QPushButton *add = button("&Import PKCS#12…");
    QPushButton *remove = button("&Delete Certificate…");
    QPushButton *sign = button("&Sign File…");
    QPushButton *exportPublic = button("&Export Certificate…");
};
}
