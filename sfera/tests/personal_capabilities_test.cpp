#include "personal_test_panel.h"

#include <QDBusMetaType>
#include <QDBusUnixFileDescriptor>
#include <QDBusVirtualObject>
#include <QCryptographicHash>
#include <QPointer>
#include <QSignalSpy>

#include <unistd.h>

namespace {
constexpr auto credentials = "ru.medusa.sfera.Credentials1";
constexpr auto object = "/ru/medusa/sfera/Credentials1";
constexpr auto unknownMethod = "org.freedesktop.DBus.Error.UnknownMethod";
const QStringList full = {"list", "import-pkcs12", "sign", "delete"};

QVariantMap capabilities(const QStringList &operations = full)
{
    return {{"provider_id", "secret-service"}, {"store_scope", "user"},
            {"implemented", operations}, {"broker_exports_private_keys", false},
            {"non_extractable_guaranteed", false}};
}

class BrokerDouble : public QDBusVirtualObject {
public:
    BrokerDouble()
        : bus(QDBusConnection::connectToBus(qEnvironmentVariable("DBUS_SESSION_BUS_ADDRESS"),
                                             QUuid::createUuid().toString()))
    {
    }

    ~BrokerDouble() override
    {
        bus.unregisterService(credentials);
        bus.unregisterObject(object);
        QDBusConnection::disconnectFromBus(bus.name());
    }

    bool start() { return bus.registerVirtualObject(object, this) && bus.registerService(credentials); }
    QString introspect(const QString &) const override { return {}; }

    bool handleMessage(const QDBusMessage &call, const QDBusConnection &) override
    {
        if (call.interface() == "org.example.PanelTest" && call.member() == "Barrier")
            return bus.send(call.createReply());
        call.setDelayedReply(true);
        calls.append(call);
        return true;
    }

    bool barrier() const
    {
        const auto message = QDBusMessage::createMethodCall(bus.baseService(), object,
                                                            "org.example.PanelTest", "Barrier");
        QDBusPendingCallWatcher pending(QDBusConnection::sessionBus().asyncCall(message));
        QSignalSpy finished(&pending, &QDBusPendingCallWatcher::finished);
        return (pending.isFinished() || finished.wait()) && !pending.isError();
    }

    bool received(int count, const QString &method) const
    {
        return calls.size() == count && calls.last().interface() == credentials && calls.last().member() == method;
    }

    bool reply(const QVariant &value)
    {
        return bus.send(calls.last().createReply(QVariantList{value}));
    }

    bool fail(const QString &name)
    {
        return bus.send(calls.last().createErrorReply(name, "fixture"));
    }

    QDBusConnection bus;
    QList<QDBusMessage> calls;
};

QVariant channelReply()
{
    int ends[2];
    if (::pipe(ends) != 0)
        return {};
    const QVariant value = QVariant::fromValue(QDBusUnixFileDescriptor(ends[1]));
    ::close(ends[0]);
    ::close(ends[1]);
    return value;
}

QString fixtureFingerprint(const QByteArray &der)
{
    const auto cert = QSslCertificate(der, QSsl::Der);
    return QStringLiteral("sha256:") +
        QString::fromLatin1(cert.digest(QCryptographicHash::Sha256).toHex());
}
}

class PersonalCapabilitiesTest : public QObject {
    Q_OBJECT

    QByteArray der;

    void populate(BrokerDouble &broker, PersonalTab &tab, int discovery = 1, bool legacy = false)
    {
        QTRY_VERIFY(broker.received(discovery, "GetCapabilities"));
        QVERIFY(legacy ? broker.fail(unknownMethod) : broker.reply(capabilities()));
        QTRY_VERIFY(broker.received(discovery + 1, "List"));
        QVERIFY(broker.reply(QVariant::fromValue(QList<QByteArray>{der})));
        QTRY_COMPARE(tab.table->rowCount(), 1);
        tab.table->selectRow(0);
    }

    void reachFinishImport(BrokerDouble &broker, PersonalTab &tab)
    {
        QTRY_VERIFY(broker.received(1, "GetCapabilities"));
        QVERIFY(broker.reply(capabilities()));
        QTRY_VERIFY(broker.received(2, "List"));
        QVERIFY(broker.reply(QVariant::fromValue(QList<QByteArray>{})));
        QTRY_VERIFY(tab.add->isEnabled());
        auto *buttons = tab.askPassword("dialog.p12");
        QVERIFY(buttons);
        buttons->button(QDialogButtonBox::Ok)->click();
        QTRY_VERIFY(broker.received(3, "BeginImport"));
        QVERIFY(broker.reply(QStringLiteral("fixture-operation")));
        QTRY_VERIFY(broker.received(4, "AuthorizeSecret"));
        {
            const auto channel = channelReply();
            QVERIFY(channel.isValid());
            QVERIFY(broker.reply(channel));
        }
        QTRY_VERIFY(broker.received(5, "FinishImport"));
    }

private slots:
    void initTestCase()
    {
        qDBusRegisterMetaType<QList<QByteArray>>();
        QFile file(QStringLiteral(SFERA_TEST_FIXTURES "/client.pem"));
        QVERIFY(file.open(QIODevice::ReadOnly));
        der = QSslCertificate(file.readAll(), QSsl::Pem).toDer();
        QVERIFY(!der.isEmpty());
        QFile input("dialog.p12");
        QVERIFY(input.open(QIODevice::WriteOnly | QIODevice::NewOnly));
        QCOMPARE(input.write("fixture"), 7);
    }

    void selectiveOperations_data()
    {
        QTest::addColumn<QStringList>("operations");
        QTest::addColumn<bool>("list");
        QTest::addColumn<bool>("add");
        QTest::addColumn<bool>("sign");
        QTest::addColumn<bool>("remove");
        QTest::newRow("none") << QStringList{} << false << false << false << false;
        QTest::newRow("no list") << QStringList{"import-pkcs12", "sign", "delete"} << false << true << false << false;
        QTest::newRow("public only") << QStringList{"list", "renew", "revoke"} << true << false << false << false;
        QTest::newRow("sign only") << QStringList{"list", "sign"} << true << false << true << false;
        QTest::newRow("delete only") << QStringList{"list", "delete"} << true << false << false << true;
    }

    void selectiveOperations()
    {
        QFETCH(QStringList, operations);
        QFETCH(bool, list);
        QFETCH(bool, add);
        QFETCH(bool, sign);
        QFETCH(bool, remove);
        BrokerDouble broker;
        QVERIFY(broker.start());
        PersonalTab tab;
        QTRY_VERIFY(broker.received(1, "GetCapabilities"));
        QVERIFY(!tab.add->isEnabled());
        QVERIFY(broker.reply(capabilities(operations)));
        if (list) {
            QTRY_VERIFY(broker.received(2, "List"));
            QVERIFY(broker.reply(QVariant::fromValue(QList<QByteArray>{der})));
            QTRY_COMPARE(tab.table->rowCount(), 1);
            QVERIFY(!tab.sign->isEnabled() && !tab.remove->isEnabled());
            tab.table->selectRow(0);
        }
        QTRY_VERIFY(tab.refreshButton->isEnabled());
        QCOMPARE(tab.add->isEnabled(), add);
        QCOMPARE(tab.sign->isEnabled(), sign);
        QCOMPARE(tab.remove->isEnabled(), remove);
        QCOMPARE(tab.exportPublic->isEnabled(), list);
        QVERIFY(broker.barrier());
        QCOMPARE(broker.calls.size(), list ? 2 : 1);
    }

    void invalidDiscoveryCannotReusePreviousActions()
    {
        BrokerDouble broker;
        QVERIFY(broker.start());
        PersonalTab tab;
        populate(broker, tab);
        QVERIFY(tab.remove->isEnabled());
        QList<QVariant> invalid = {QStringLiteral("wrong signature"), QVariantMap{}};
        for (auto key : {"provider_id", "store_scope", "implemented", "broker_exports_private_keys",
                         "non_extractable_guaranteed"}) {
            auto fields = capabilities();
            fields.remove(key);
            invalid.append(fields);
        }
        for (const auto &change : QList<QVariantMap>{{{"provider_id", " "}}, {{"store_scope", "system"}},
                 {{"implemented", "list"}}, {{"broker_exports_private_keys", "false"}},
                 {{"broker_exports_private_keys", true}}, {{"non_extractable_guaranteed", true}}}) {
            auto fields = capabilities();
            fields.insert(change);
            invalid.append(fields);
        }
        int count = 2;
        for (const auto &value : invalid) {
            tab.refreshButton->click();
            ++count;
            QTRY_VERIFY(broker.received(count, "GetCapabilities"));
            QVERIFY(broker.reply(value));
            QTRY_VERIFY(tab.refreshButton->isEnabled());
            QCOMPARE(tab.table->rowCount(), 0);
            QVERIFY(!tab.add->isEnabled() && !tab.sign->isEnabled() && !tab.remove->isEnabled());
        }
        for (auto error : {"ru.medusa.sfera.Error.UnknownMethod", "org.freedesktop.DBus.Error.AccessDenied",
                           "org.freedesktop.DBus.Error.UnknownInterface"}) {
            tab.refreshButton->click();
            ++count;
            QTRY_VERIFY(broker.received(count, "GetCapabilities"));
            QVERIFY(broker.fail(error));
            QTRY_VERIFY(tab.refreshButton->isEnabled());
            QVERIFY(!tab.add->isEnabled());
        }
        QVERIFY(broker.barrier());
        QCOMPARE(broker.calls.size(), count);
    }

    void legacyDeleteIsSuppressedForItsOwner()
    {
        BrokerDouble first, second;
        QVERIFY(first.start());
        PersonalTab tab;
        populate(first, tab, 1, true);
        QVERIFY(tab.add->isEnabled() && tab.sign->isEnabled());
        QVERIFY(tab.submitDelete(true));
        QTRY_VERIFY(first.received(3, "Delete"));
        QVERIFY(first.fail(unknownMethod));
        QTRY_VERIFY(tab.refreshButton->isEnabled());
        QVERIFY(!tab.remove->isEnabled());
        tab.refreshButton->click();
        populate(first, tab, 4, true);
        QVERIFY(!tab.remove->isEnabled() && tab.sign->isEnabled());
        QVERIFY(first.bus.unregisterService(credentials));
        QVERIFY(second.start());
        populate(second, tab);
        QVERIFY(tab.remove->isEnabled());
    }

    void comparePreviousCertificateLocally()
    {
        BrokerDouble broker;
        QVERIFY(broker.start());
        PersonalTab tab;
        populate(broker, tab);
        auto *compare = tab.button("&Compare Fingerprint…");
        QVERIFY(compare && compare->isEnabled());
        tab.table->clearSelection();
        compare->click();
        auto *dialog = qobject_cast<QDialog *>(QApplication::activeModalWidget());
        QVERIFY(dialog);
        const auto shows = [](QDialog *window, const QString &fragment) {
            for (auto *label : window->findChildren<QLabel *>()) {
                if (label->isVisible() && label->text().contains(fragment))
                    return true;
            }
            return false;
        };
        QVERIFY(shows(dialog, "contact the issuer"));
        QVERIFY(!dialog->findChild<QLineEdit *>());
        dialog->reject();
        tab.table->selectRow(0);
        compare->click();
        dialog = qobject_cast<QDialog *>(QApplication::activeModalWidget());
        QVERIFY(dialog);
        auto *entry = dialog->findChild<QLineEdit *>();
        QVERIFY(entry);
        const auto id = fixtureFingerprint(der);
        entry->setText(id);
        QVERIFY(shows(dialog, "public certificates match"));
        QVERIFY(shows(dialog, "does not verify the private key"));
        entry->setText(id + u'\n');
        QVERIFY(shows(dialog, "Invalid SHA-256"));
        QVERIFY(!shows(dialog, "public certificates match"));
        auto other = id;
        other.back() = id.back() == u'0' ? u'1' : u'0';
        entry->setText(other);
        QVERIFY(shows(dialog, "fingerprints differ"));
        entry->setText(id.mid(7));
        QVERIFY(shows(dialog, "public certificates match"));
        entry->clear();
        QVERIFY(!shows(dialog, "public certificates match"));
        dialog->reject();
        QVERIFY(tab.details->toPlainText().contains(id));
        QVERIFY(broker.barrier());
        QCOMPARE(broker.calls.size(), 2);
    }

    void cancelledDialogsDoNotCallBroker()
    {
        BrokerDouble broker;
        QVERIFY(broker.start());
        PersonalTab tab;
        populate(broker, tab);
        QVERIFY(tab.submitDelete(false));
        auto *buttons = tab.askPassword("dialog.p12");
        QVERIFY(buttons);
        buttons->button(QDialogButtonBox::Cancel)->click();
        QVERIFY(tab.add->isEnabled());
        QVERIFY(broker.barrier());
        QCOMPARE(broker.calls.size(), 2);
    }

    void replacingOwnerRejectsDialog_data()
    {
        QTest::addColumn<QString>("operation");
        for (auto operation : {"import", "sign", "delete", "compare"})
            QTest::newRow(operation) << QString::fromLatin1(operation);
    }

    void replacingOwnerRejectsDialog()
    {
        QFETCH(QString, operation);
        BrokerDouble first, second;
        QVERIFY(first.start());
        PersonalTab tab;
        populate(first, tab);
        if (operation == "import")
            QVERIFY(tab.askPassword("dialog.p12"));
        else if (operation == "sign")
            tab.sign->click();
        else if (operation == "compare")
            tab.button("&Compare Fingerprint…")->click();
        else
            tab.remove->click();
        QPointer<QWidget> dialog = QApplication::activeModalWidget();
        QVERIFY(dialog);
        QVERIFY(first.bus.unregisterService(credentials));
        QVERIFY(second.start());
        QTRY_VERIFY(second.received(1, "GetCapabilities"));
        QVERIFY(!dialog || !dialog->isVisible());
        QCOMPARE(tab.table->rowCount(), 0);
        QVERIFY(!tab.add->isEnabled());
        QVERIFY(second.reply(capabilities({"import-pkcs12"})));
        QTRY_VERIFY(tab.add->isEnabled());
        QVERIFY(first.barrier() && second.barrier());
        QCOMPARE(first.calls.size(), 2);
        QCOMPARE(second.calls.size(), 1);
    }

    void staleListCannotPopulateNewOwner()
    {
        BrokerDouble first, second;
        QVERIFY(first.start());
        PersonalTab tab;
        QTRY_VERIFY(first.received(1, "GetCapabilities"));
        QVERIFY(first.reply(capabilities()));
        QTRY_VERIFY(first.received(2, "List"));
        QVERIFY(first.bus.unregisterService(credentials));
        QVERIFY(second.start());
        QTRY_VERIFY(second.received(1, "GetCapabilities"));
        QVERIFY(first.reply(QVariant::fromValue(QList<QByteArray>{der})));
        QVERIFY(first.barrier());
        QCOMPARE(tab.table->rowCount(), 0);
        QVERIFY(!tab.refreshButton->isEnabled());
        QVERIFY(second.reply(capabilities({})));
        QTRY_VERIFY(tab.refreshButton->isEnabled());
        QCOMPARE(tab.table->rowCount(), 0);
    }

    void replacementDuringReconciliationDiscardsOldCapabilities()
    {
        BrokerDouble first, second;
        QVERIFY(first.start());
        PersonalTab tab;
        populate(first, tab);
        QVERIFY(tab.submitDelete(true));
        QTRY_VERIFY(first.received(3, "Delete"));
        auto *stop = tab.button("Stop &Waiting");
        QVERIFY(stop && stop->isVisible());
        stop->click();
        QTRY_VERIFY(first.received(4, "GetCapabilities"));
        QVERIFY(first.bus.unregisterService(credentials));
        QVERIFY(second.start());
        QTRY_VERIFY(second.received(1, "GetCapabilities"));
        QVERIFY(first.reply(capabilities()));
        QVERIFY(first.barrier());
        QVERIFY(!tab.refreshButton->isEnabled());
        populate(second, tab);
        QVERIFY(first.barrier());
        QCOMPARE(first.calls.size(), 4);
        QVERIFY(tab.shows("outcome of an earlier"));
        tab.refreshButton->click();
        populate(second, tab, 3);
        QVERIFY(!tab.shows("outcome of an earlier"));
    }

    void canonicalFinishImportSelectsCertificate()
    {
        BrokerDouble broker;
        QVERIFY(broker.start());
        PersonalTab tab;
        reachFinishImport(broker, tab);
        QVERIFY(!QTest::currentTestFailed());
        QVERIFY(broker.reply(fixtureFingerprint(der)));
        QTRY_VERIFY(broker.received(6, "GetCapabilities"));
        QVERIFY(broker.reply(capabilities()));
        QTRY_VERIFY(broker.received(7, "List"));
        QVERIFY(broker.reply(QVariant::fromValue(QList<QByteArray>{der})));
        QTRY_VERIFY(tab.details->toPlainText().contains(fixtureFingerprint(der)));
        QVERIFY(tab.shows("Import succeeded."));
        QVERIFY(!tab.shows("outcome of an earlier"));
    }

    void malformedFinishImportNeedsExplicitRefresh_data()
    {
        QTest::addColumn<QVariantList>("arguments");
        const auto id = fixtureFingerprint(der);
        QTest::newRow("empty") << QVariantList{QString()};
        QTest::newRow("trailing newline") << QVariantList{id + u'\n'};
        QTest::newRow("wrong type") << QVariantList{true};
        QTest::newRow("extra argument") << QVariantList{id, true};
    }

    void malformedFinishImportNeedsExplicitRefresh()
    {
        QFETCH(QVariantList, arguments);
        BrokerDouble broker;
        QVERIFY(broker.start());
        PersonalTab tab;
        reachFinishImport(broker, tab);
        QVERIFY(!QTest::currentTestFailed());
        QVERIFY(broker.bus.send(broker.calls.last().createReply(arguments)));
        QTRY_VERIFY(tab.refreshButton->isEnabled() || broker.calls.size() > 5);
        QVERIFY(!tab.shows("Import succeeded."));
        QVERIFY(tab.shows("outcome of an earlier"));
        QVERIFY(tab.refreshButton->isEnabled());
        QVERIFY(broker.barrier());
        QCOMPARE(broker.calls.size(), 5);
        tab.refreshButton->click();
        populate(broker, tab, 6);
        QTRY_VERIFY(tab.details->toPlainText().contains(fixtureFingerprint(der)));
        QVERIFY(!tab.shows("outcome of an earlier"));
        QVERIFY(broker.barrier());
        QCOMPARE(broker.calls.size(), 7);
    }

    void ownerChangeDuringImportRecoversWithoutRetrying()
    {
        BrokerDouble first, second;
        QVERIFY(first.start());
        PersonalTab tab;
        reachFinishImport(first, tab);
        QVERIFY(!QTest::currentTestFailed());
        QVERIFY(first.bus.unregisterService(credentials));
        QVERIFY(second.start());
        populate(second, tab);
        const auto fingerprint = fixtureFingerprint(der);
        QTRY_VERIFY(tab.details->toPlainText().contains(fingerprint));
        QVERIFY(tab.shows("outcome of an earlier"));
        tab.refreshButton->click();
        QTRY_VERIFY(second.received(3, "GetCapabilities"));
        QVERIFY(second.reply(capabilities()));
        QTRY_VERIFY(second.received(4, "List"));
        QVERIFY(second.fail(QStringLiteral("org.freedesktop.DBus.Error.AccessDenied")));
        QTRY_VERIFY(tab.refreshButton->isEnabled());
        QVERIFY(tab.shows("outcome of an earlier"));
        tab.refreshButton->click();
        populate(second, tab, 5);
        QTRY_VERIFY(tab.details->toPlainText().contains(fingerprint));
        QVERIFY(!tab.shows("outcome of an earlier"));
        QVERIFY(first.barrier());
        QVERIFY(second.barrier());
        QCOMPARE(first.calls.size(), 5);
        QCOMPARE(second.calls.size(), 6);
    }
};

int main(int argc, char **argv)
{
    if (!personalTestEnvironment())
        return 1;
    QApplication app(argc, argv);
    PersonalCapabilitiesTest test;
    return QTest::qExec(&test, argc, argv);
}

#include "personal_capabilities_test.moc"
