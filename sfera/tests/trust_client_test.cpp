#include "trust_client.h"

#include <QDBusVirtualObject>
#include <QDir>
#include <QFileInfo>
#include <QRegularExpression>
#include <QTest>
#include <optional>

namespace {
QString privateAddress()
{
    const auto dir = qEnvironmentVariable("SFERA_TRUST_TEST_DIR");
    const auto address = qEnvironmentVariable("DBUS_SESSION_BUS_ADDRESS");
    if (!QRegularExpression("\\A/tmp/[A-Za-z0-9._/-]+\\z").match(dir).hasMatch()
        || QDir::cleanPath(dir) != dir || QFileInfo(dir).canonicalFilePath() != dir)
        return {};
    const auto socket = dir + "/bus";
    const auto prefix = "unix:path=" + socket;
    const auto suffix = address.mid(prefix.size());
    if (QFileInfo(socket).isSymLink() || !address.startsWith(prefix)
        || (!suffix.isEmpty() && !QRegularExpression("\\A,guid=[0-9a-fA-F]{32}\\z").match(suffix).hasMatch()))
        return {};
    return address;
}

class CredentialDouble : public QDBusVirtualObject {
public:
    QVariant answer;
    QString error;

    QString introspect(const QString &) const override { return {}; }

    bool handleMessage(const QDBusMessage &call, const QDBusConnection &bus) override
    {
        if (call.interface() != "org.niti.v1.Credential" || call.member() != "ListTrustAnchors"
            || !call.arguments().isEmpty())
            return false;
        return bus.send(error.isEmpty() ? call.createReply(answer)
                                        : call.createErrorReply(error, QStringLiteral("fixture failure")));
    }
};
}

class TrustClientTest : public QObject {
    Q_OBJECT

private slots:
    void separatesEmptyFromUnavailable()
    {
        const auto address = privateAddress();
        QVERIFY(!address.isEmpty());
        auto server = QDBusConnection::connectToBus(address, "sfera-trust-test-server");
        auto bus = QDBusConnection::connectToBus(address, "sfera-trust-test-client");
        QVERIFY(server.isConnected() && bus.isConnected());
        CredentialDouble fixture;
        QVERIFY(server.registerVirtualObject("/org/niti/v1", &fixture));
        QVERIFY(server.registerService("org.niti.v1"));
        TrustClient client(bus);
        QStringList labels;
        std::optional<bool> available;
        const auto refresh = [&] {
            available.reset();
            client.refresh([&](const QStringList &response, bool success) {
                labels = response;
                available = success;
            });
        };

        fixture.answer = QStringList{"Example CA", "", "Example CA"};
        refresh();
        QTRY_VERIFY(available.has_value());
        QVERIFY(*available);
        QCOMPARE(labels, (QStringList{"Example CA", "", "Example CA"}));

        fixture.answer = QStringList{};
        refresh();
        QTRY_VERIFY(available.has_value());
        QVERIFY(*available);
        QVERIFY(labels.isEmpty());

        fixture.error = "org.niti.error.ServiceUnavailable";
        refresh();
        QTRY_VERIFY(available.has_value());
        QVERIFY(!*available);
        QVERIFY(labels.isEmpty());

        fixture.error.clear();
        fixture.answer = QStringLiteral("wrong signature");
        refresh();
        QTRY_VERIFY(available.has_value());
        QVERIFY(!*available);
        QVERIFY(labels.isEmpty());
    }
};

QTEST_GUILESS_MAIN(TrustClientTest)
#include "trust_client_test.moc"
