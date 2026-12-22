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
        for (auto *candidate : findChildren<QPushButton *>()) {
            if (candidate->text() == caption)
                return candidate;
        }
        return nullptr;
    }

    bool shows(const QString &fragment) const
    {
        for (auto *label : findChildren<QLabel *>()) {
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
        add->trigger();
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
        return list->count() == 1 && list->currentItem() && list->currentItem()->isSelected()
            && details->toPlainText().contains(expectedId());
    }

    QListWidget *list = findChild<QListWidget *>(QStringLiteral("certificateList"));
    QPlainTextEdit *details = findChild<QPlainTextEdit *>(QStringLiteral("certificateDetails"));
    QLineEdit *search = findChild<QLineEdit *>(QStringLiteral("certificateSearch"));
    QToolButton *filter = findChild<QToolButton *>(QStringLiteral("certificateFilter"));
    QMenu *filterPopup = findChild<QMenu *>(QStringLiteral("certificateFilterPopup"));
    QComboBox *scope = findChild<QComboBox *>(QStringLiteral("certificateScope"));
    QComboBox *expiry = findChild<QComboBox *>(QStringLiteral("certificateExpiry"));
    QComboBox *issuer = findChild<QComboBox *>(QStringLiteral("certificateIssuer"));
    QPushButton *reset = findChild<QPushButton *>(QStringLiteral("certificateReset"));
    QPushButton *showResults = findChild<QPushButton *>(QStringLiteral("certificateShowResults"));
    QLabel *count = findChild<QLabel *>(QStringLiteral("certificateCount"));
    QPushButton *importButton = findChild<QPushButton *>(QStringLiteral("certificateImport"));
    QAction *add = findChild<QAction *>(QStringLiteral("personalImport"));
    QAction *machineImport = findChild<QAction *>(QStringLiteral("machineImport"));
    QPushButton *first = findChild<QPushButton *>(QStringLiteral("machineFirst"));
    QPushButton *next = findChild<QPushButton *>(QStringLiteral("machineNext"));
    QPushButton *load = findChild<QPushButton *>(QStringLiteral("machineLoad"));
    QPushButton *refreshButton = button("&Refresh");
    QPushButton *remove = button("&Delete Certificate…");
    QPushButton *sign = button("&Sign File…");
    QPushButton *exportPublic = button("&Export Certificate…");
};
}
