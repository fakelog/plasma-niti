#include "machine_test_panel.h"

#include <QDBusVirtualObject>
#include <QPointer>
#include <QSignalSpy>
#include <QTest>
#include <optional>

namespace {
constexpr auto service = "ru.medusa.sfera.MachineCertificates1";
constexpr auto path = "/ru/medusa/sfera/MachineCertificates1";

QString id(int number)
{
    return QStringLiteral("sha256:%1").arg(number, 64, 16, QLatin1Char('0'));
}

class Catalog : public QDBusVirtualObject {
public:
    explicit Catalog(const QString &name)
        : bus(QDBusConnection::connectToBus(privateAddress(), name))
    {
    }

    ~Catalog() override
    {
        bus.unregisterService(service);
        bus.unregisterObject(path);
        QDBusConnection::disconnectFromBus(bus.name());
    }

    bool start()
    {
        return bus.isConnected() && bus.registerVirtualObject(path, this) && bus.registerService(service);
    }

    QString introspect(const QString &) const override { return {}; }

    bool handleMessage(const QDBusMessage &call, const QDBusConnection &) override
    {
        if (call.interface() == "org.example.SferaTest" && call.member() == "Barrier")
            return bus.send(call.createReply());
        call.setDelayedReply(true);
        calls.append(call);
        return true;
    }

    // The round trip uses the same two connections as the calls and replies under test.
    bool barrier() const
    {
        const auto message = QDBusMessage::createMethodCall(bus.baseService(), path,
                                                            "org.example.SferaTest", "Barrier");
        QDBusPendingCallWatcher pending(QDBusConnection::systemBus().asyncCall(message));
        QSignalSpy finished(&pending, &QDBusPendingCallWatcher::finished);
        return (pending.isFinished() || finished.wait()) && !pending.isError();
    }

    bool received(const QString &member, const QString &signature) const
    {
        const auto &call = calls.constLast();
        return call.interface() == service && call.member() == member && call.signature() == signature
            && call.isInteractiveAuthorizationAllowed();
    }

    bool reply(const QVariantList &values = {})
    {
        return bus.send(calls.constLast().createReply(values));
    }

    bool page(const QStringList &ids)
    {
        return reply({QVariant::fromValue(ids)});
    }

    bool fail(const QString &name)
    {
        return bus.send(calls.constLast().createErrorReply(name, QStringLiteral("fixture error")));
    }

    QDBusConnection bus;
    QList<QDBusMessage> calls;
};
}

class MachineClientTest : public QObject {
    Q_OBJECT

private slots:
    void importAndDeleteRequireExplicitActions()
    {
        Catalog server("actions");
        QVERIFY(server.start());
        Tab tab;
        QVERIFY(tab.chooseFile(false));
        QVERIFY(server.barrier());
        QCOMPARE(server.calls.size(), 0);
        QVERIFY(tab.chooseFile(true));
        QTRY_COMPARE(server.calls.size(), 1);
        QVERIFY(server.received("ImportCertificate", "h"));
        const auto fd = server.calls.last().arguments().first().value<QDBusUnixFileDescriptor>();
        QVERIFY(fd.isValid());
        QFile sent;
        QFile source(clientPemPath());
        QVERIFY(sent.open(fd.fileDescriptor(), QIODevice::ReadOnly));
        QVERIFY(source.open(QIODevice::ReadOnly));
        QVERIFY(source.size() > 0 && sent.readAll() == source.readAll());
        QVERIFY(server.reply({id(1)}));
        QTRY_VERIFY(tab.shows(id(1)));

        tab.first->click();
        QTRY_COMPARE(server.calls.size(), 2);
        QVERIFY(server.received("ListCertificates", "su"));
        QCOMPARE(server.calls.last().arguments(), (QVariantList{QString(), 128u}));
        QVERIFY(server.page({id(1), id(2)}));
        QTRY_COMPARE(tab.ids->count(), 2);
        QCOMPARE(tab.ids->item(1)->text(), id(2));
        tab.ids->setCurrentRow(1);
        auto *box = tab.askToDelete();
        QVERIFY(box);
        box->button(QMessageBox::Cancel)->click();
        QVERIFY(tab.remove->isEnabled());
        QVERIFY(server.barrier());
        QCOMPARE(server.calls.size(), 2);
        QVERIFY(tab.confirmDeletion(id(2)));
        QTRY_COMPARE(server.calls.size(), 3);
        QVERIFY(server.received("DeleteCertificate", "s"));
        QCOMPARE(server.calls.last().arguments(), QVariantList{id(2)});
        QVERIFY(server.fail("ru.medusa.sfera.Error.Denied"));
        QTRY_VERIFY(tab.shows("denied"));
        QCOMPARE(tab.ids->count(), 2);
        QCOMPARE(tab.ids->currentRow(), 1);
        QVERIFY(!tab.shows("unknown"));

        QVERIFY(tab.confirmDeletion(id(2)));
        QTRY_COMPARE(server.calls.size(), 4);
        QVERIFY(server.received("DeleteCertificate", "s"));
        QVERIFY(server.reply());
        QTRY_VERIFY(tab.shows("deleted"));
        QCOMPARE(tab.ids->count(), 0);
        QVERIFY(!tab.remove->isEnabled());
        tab.first->click();
        QTRY_COMPARE(server.calls.size(), 5);
        QVERIFY(server.received("ListCertificates", "su"));
        QVERIFY(server.page({id(1)}));
        QTRY_COMPARE(tab.ids->count(), 1);
        QCOMPARE(tab.ids->item(0)->text(), id(1));
    }

    void ownerChangeInvalidatesPageAndOpenConfirmation()
    {
        Catalog original("pages"), replacement("new-pages");
        QVERIFY(original.start());
        Tab tab;
        tab.first->click();
        QTRY_COMPARE(original.calls.size(), 1);
        QStringList page;
        for (int i = 0; i < 128; ++i)
            page.append(id(i));
        QVERIFY(original.page(page));
        QTRY_VERIFY(tab.next->isEnabled());
        tab.next->click();
        QTRY_COMPARE(original.calls.size(), 2);
        QVERIFY(original.received("ListCertificates", "su"));
        QCOMPARE(original.calls.last().arguments(), (QVariantList{id(127), 128u}));
        QVERIFY(original.page({id(128)}));
        QTRY_COMPARE(tab.ids->count(), 1);
        QCOMPARE(tab.ids->item(0)->text(), id(128));
        QVERIFY(!tab.next->isEnabled());
        tab.ids->setCurrentRow(0);
        QPointer<QMessageBox> box = tab.askToDelete();
        QVERIFY(box);
        QVERIFY(original.bus.unregisterService(service));
        QVERIFY(replacement.start());
        QTRY_VERIFY(!box || !box->isVisible());
        QCOMPARE(tab.ids->count(), 0);
        QVERIFY(!tab.remove->isEnabled());
        tab.first->click();
        QTRY_COMPARE(replacement.calls.size(), 1);
        QVERIFY(replacement.received("ListCertificates", "su"));
        QCOMPARE(replacement.calls.last().arguments().first().toString(), QString());
        QVERIFY(replacement.page({}));
        QTRY_VERIFY(tab.shows("empty"));
        QCOMPARE(original.calls.size(), 2);
    }

    void uncertainWriteSurvivesLateReplyDenialAndAnotherImport()
    {
        Catalog original("writes"), replacement("new-writes");
        QVERIFY(original.start());
        Tab tab;
        QVERIFY(tab.chooseFile(true));
        QTRY_COMPARE(original.calls.size(), 1);
        QVERIFY(original.received("ImportCertificate", "h"));
        QVERIFY(original.bus.unregisterService(service));
        QVERIFY(replacement.start());
        QTRY_VERIFY(tab.shows("unknown"));
        tab.first->click();
        QTRY_COMPARE(replacement.calls.size(), 1);
        QVERIFY(replacement.received("ListCertificates", "su"));
        QVERIFY(original.reply({id(1)}));
        QVERIFY(original.barrier());
        QVERIFY(!tab.first->isEnabled());
        QVERIFY(!tab.shows(id(1)));
        QVERIFY(tab.shows("unknown"));
        QVERIFY(replacement.fail("ru.medusa.sfera.Error.Denied"));
        QTRY_VERIFY(tab.shows("denied"));
        QVERIFY(tab.shows("unknown"));

        QVERIFY(tab.chooseFile(true));
        QTRY_COMPARE(replacement.calls.size(), 2);
        QVERIFY(replacement.received("ImportCertificate", "h"));
        QVERIFY(replacement.reply({id(2)}));
        QTRY_VERIFY(tab.shows(id(2)));
        QVERIFY(tab.shows("unknown"));
        QVERIFY(!tab.shows("last machine catalog change"));
        tab.first->click();
        QVERIFY(tab.shows("unknown"));
        QTRY_COMPARE(replacement.calls.size(), 3);
        QVERIFY(replacement.received("ListCertificates", "su"));
        QVERIFY(replacement.page({id(2)}));
        QTRY_COMPARE(tab.ids->count(), 1);
        QVERIFY(!tab.shows("unknown"));
        QCOMPARE(original.calls.size(), 1);
    }

    void continuationAndDeleteNeverFollowAReassignedName()
    {
        using Error = MachineClient::Error;
        Catalog original("owner"), replacement("replacement");
        QVERIFY(original.start());
        MachineClient client(QDBusConnection::systemBus());
        std::optional<Error> result;
        QStringList ids;
        QString sender;
        const auto read = [&](Error error, QStringList page, QString from) {
            result = error;
            ids = page;
            sender = from;
        };
        client.list({}, {}, 1, read);
        QTRY_COMPARE(original.calls.size(), 1);
        QVERIFY(original.page({id(1)}));
        QTRY_VERIFY(result.has_value());
        QCOMPARE(*result, Error::None);
        QCOMPARE(sender, original.bus.baseService());
        const auto owner = sender;
        QVERIFY(original.bus.unregisterService(service));
        QVERIFY(replacement.start());

        result.reset();
        client.list(owner, id(1), 1, read);
        QTRY_COMPARE(original.calls.size() + replacement.calls.size(), 2);
        QCOMPARE(replacement.calls.size(), 0);
        QVERIFY(original.received("ListCertificates", "su"));
        QVERIFY(original.page({id(1)}));
        QTRY_VERIFY(result.has_value());
        QCOMPARE(*result, Error::Unavailable);
        QVERIFY(ids.isEmpty() && sender.isEmpty());

        result.reset();
        client.remove(owner, id(1), [&](Error error) { result = error; });
        QTRY_COMPARE(original.calls.size() + replacement.calls.size(), 3);
        QCOMPARE(replacement.calls.size(), 0);
        QVERIFY(original.received("DeleteCertificate", "s"));
        QVERIFY(original.reply({true}));
        QTRY_VERIFY(result.has_value());
        QCOMPARE(*result, Error::OutcomeUnknown);
    }

    void absentCatalogDoesNotLeaveImportUnconfirmed()
    {
        MachineClient client(QDBusConnection::systemBus());
        QFile file(clientPemPath());
        QVERIFY(file.open(QIODevice::ReadOnly));
        std::optional<MachineClient::Error> result;
        bool dispatched = false;
        client.importCertificate(QDBusUnixFileDescriptor(file.handle()),
            [&](MachineClient::Error error, const QString &) { result = error; },
            [&] { dispatched = true; });
        QTRY_VERIFY(result.has_value());
        QCOMPARE(*result, MachineClient::Error::Unavailable);
        QVERIFY(!dispatched);
    }

    void distinguishesFailureToStartFromUnconfirmedImport()
    {
        using Error = MachineClient::Error;
        Catalog server("errors");
        QVERIFY(server.start());
        MachineClient client(QDBusConnection::systemBus());
        QFile file(clientPemPath());
        QVERIFY(file.open(QIODevice::ReadOnly));
        std::optional<Error> result;
        const auto done = [&](Error error, const QString &returnedId) {
            QVERIFY(returnedId.isEmpty());
            result = error;
        };
        client.importCertificate(QDBusUnixFileDescriptor(file.handle()), done);
        QTRY_COMPARE(server.calls.size(), 1);
        QVERIFY(server.fail("org.freedesktop.DBus.Error.Spawn.ExecFailed"));
        QTRY_VERIFY(result.has_value());
        QCOMPARE(*result, Error::Unavailable);
        result.reset();
        client.importCertificate(QDBusUnixFileDescriptor(file.handle()), done);
        QTRY_COMPARE(server.calls.size(), 2);
        QVERIFY(server.reply({QStringLiteral("invalid id")}));
        QTRY_VERIFY(result.has_value());
        QCOMPARE(*result, Error::OutcomeUnknown);
    }
};

int main(int argc, char **argv)
{
    if (!validMachinePanelEnvironment())
        return 1;
    QApplication app(argc, argv);
    MachineClientTest test;
    return QTest::qExec(&test, argc, argv);
}

#include "machine_client_test.moc"
