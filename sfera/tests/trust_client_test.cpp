#include "trust_client.h"

#include <QDBusMetaType>
#include <QDBusVirtualObject>
#include <QDir>
#include <QFileInfo>
#include <QRegularExpression>
#include <QScopeGuard>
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
    explicit CredentialDouble(QString method) : m_method(std::move(method)) {}

    QVariant answer;
    QString error;

    QString introspect(const QString &) const override { return {}; }

    bool handleMessage(const QDBusMessage &call, const QDBusConnection &bus) override
    {
        if (call.interface() != "org.niti.v1.Credential"
            || call.member() != m_method
            || !call.arguments().isEmpty())
            return false;
        return bus.send(error.isEmpty() ? call.createReply(answer)
                                        : call.createErrorReply(error, QStringLiteral("fixture failure")));
    }

private:
    const QString m_method;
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
        CredentialDouble fixture(QStringLiteral("ListTrustAnchors"));
        QVERIFY(server.registerVirtualObject("/org/niti/v1", &fixture));
        QVERIFY(server.registerService("org.niti.v1"));
        const auto releaseName = qScopeGuard([&] { server.unregisterService("org.niti.v1"); });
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

    void validatesManagedSnapshot()
    {
        const auto address = privateAddress();
        QVERIFY(!address.isEmpty());
        auto server = QDBusConnection::connectToBus(address, "sfera-trust-managed-test-server");
        auto bus = QDBusConnection::connectToBus(address, "sfera-trust-managed-test-client");
        QVERIFY(server.isConnected() && bus.isConnected());
        CredentialDouble fixture(QStringLiteral("ListManagedTrustCandidates"));
        QVERIFY(server.registerVirtualObject("/org/niti/v1", &fixture));
        QVERIFY(server.registerService("org.niti.v1"));
        const auto releaseName = qScopeGuard([&] { server.unregisterService("org.niti.v1"); });
        qDBusRegisterMetaType<QList<QVariantMap>>();
        TrustClient client(bus);
        QList<ManagedTrustCandidate> candidates;
        std::optional<bool> available;
        const auto refresh = [&] {
            available.reset();
            client.refreshManaged([&](const QList<ManagedTrustCandidate> &response, bool success) {
                candidates = response;
                available = success;
            });
        };

        const auto id = QStringLiteral("sha256:") + QString(64, 'a');
        const QVariantMap anchor{
            {"credential_id", id}, {"subject", QStringLiteral("<Fixture CA>")},
            {"issuer", QStringLiteral("Fixture Issuer")}, {"source_available", false},
            {"managed_anchor", true},
        };
        fixture.answer = QVariant::fromValue(QList<QVariantMap>{anchor});
        refresh();
        QTRY_VERIFY(available.has_value());
        QVERIFY(*available);
        QCOMPARE(candidates.size(), 1);
        QCOMPARE(candidates.first().credentialId, id);
        QCOMPARE(candidates.first().subject, QStringLiteral("<Fixture CA>"));
        QCOMPARE(candidates.first().issuer, QStringLiteral("Fixture Issuer"));
        QVERIFY(!candidates.first().sourceAvailable);
        QVERIFY(candidates.first().managedAnchor);

        fixture.answer = QVariant::fromValue(QList<QVariantMap>{});
        refresh();
        QTRY_VERIFY(available.has_value());
        QVERIFY(*available);
        QVERIFY(candidates.isEmpty());

        auto invalid = anchor;
        invalid["source_available"] = QStringLiteral("false");
        for (const auto &rows : {QList<QVariantMap>{invalid}, QList<QVariantMap>{anchor, anchor}}) {
            fixture.answer = QVariant::fromValue(rows);
            refresh();
            QTRY_VERIFY(available.has_value());
            QVERIFY(!*available);
            QVERIFY(candidates.isEmpty());
        }

        fixture.error = "org.freedesktop.DBus.Error.UnknownMethod";
        refresh();
        QTRY_VERIFY(available.has_value());
        QVERIFY(!*available);
        QVERIFY(candidates.isEmpty());
    }
};

QTEST_GUILESS_MAIN(TrustClientTest)
#include "trust_client_test.moc"
