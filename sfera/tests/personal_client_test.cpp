#include "personal_test_panel.h"

class PersonalClientTest : public QObject {
    Q_OBJECT

private slots:
    void cancelImport()
    {
        PersonalTab tab;
        QTRY_VERIFY(tab.add && tab.add->isEnabled());
        QVERIFY(tab.submitImport(false));
        QVERIFY(tab.add->isEnabled());
        QCOMPARE(tab.table->rowCount(), 0);
    }

    void denyImport()
    {
        PersonalTab tab;
        QTRY_VERIFY(tab.add && tab.add->isEnabled());
        QVERIFY(tab.submitImport(true));
        QTRY_VERIFY(tab.shows("denied"));
        QCOMPARE(tab.table->rowCount(), 0);
    }

    void importIdentity()
    {
        PersonalTab tab;
        QTRY_VERIFY(tab.add && tab.add->isEnabled());
        QVERIFY(tab.submitImport(true));
        QTRY_VERIFY(tab.selected() && tab.add->isEnabled());
    }

    void reimportIdentity()
    {
        PersonalTab tab;
        QTRY_COMPARE(tab.table->rowCount(), 1);
        tab.table->selectRow(0);
        QVERIFY(tab.selected());
        QVERIFY(tab.submitImport(true));
        QTRY_VERIFY(tab.shows("already present") && tab.shows("key was not replaced"));
        QVERIFY(tab.selected() && tab.add->isEnabled());
    }

    void exportPublicCertificate()
    {
        PersonalTab tab;
        QTRY_COMPARE(tab.table->rowCount(), 1);
        tab.table->selectRow(0);
        QVERIFY(tab.selected());
        QVERIFY(tab.exportPublic && tab.exportPublic->isEnabled());
        tab.exportPublic->click();
        QVERIFY(tab.choose("exported.pem"));
    }

    void signFile()
    {
        PersonalTab tab;
        QTRY_COMPARE(tab.table->rowCount(), 1);
        tab.table->selectRow(0);
        QVERIFY(tab.selected());
        QVERIFY(tab.sign && tab.sign->isEnabled());
        tab.sign->click();
        QVERIFY(tab.choose("payload.bin"));
        QTRY_VERIFY(qobject_cast<QFileDialog *>(QApplication::activeModalWidget()));
        QVERIFY(tab.choose("payload.bin.sig"));
        QVERIFY(QFileInfo("payload.bin.sig").size() > 0);
    }

    void cancelDelete()
    {
        PersonalTab tab;
        QTRY_COMPARE(tab.table->rowCount(), 1);
        tab.table->selectRow(0);
        QVERIFY(tab.submitDelete(false));
        QVERIFY(tab.selected() && tab.remove->isEnabled());
    }

    void denyDelete()
    {
        PersonalTab tab;
        QTRY_COMPARE(tab.table->rowCount(), 1);
        tab.table->selectRow(0);
        QVERIFY(tab.submitDelete(true));
        QTRY_VERIFY(tab.shows("denied"));
        QVERIFY(tab.selected() && tab.remove->isEnabled());
    }

    void deleteIdentity()
    {
        PersonalTab tab;
        QTRY_COMPARE(tab.table->rowCount(), 1);
        tab.table->selectRow(0);
        QVERIFY(tab.submitDelete(true));
        QTRY_VERIFY(tab.shows("Personal certificate and private key deleted.")
                    && tab.shows("No personal certificates."));
        QVERIFY(tab.refreshButton && tab.refreshButton->isEnabled());
        QCOMPARE(tab.table->rowCount(), 0);
        QVERIFY(!tab.remove->isEnabled());
    }
};

int main(int argc, char **argv)
{
    if (!personalTestEnvironment() || qEnvironmentVariableIsEmpty("SFERA_EXPECTED_ID"))
        return 1;
    QApplication app(argc, argv);
    PersonalClientTest test;
    return QTest::qExec(&test, argc, argv);
}

#include "personal_client_test.moc"
