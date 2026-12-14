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
    bool delay = false;
    std::optional<QDBusMessage> pending;

    QString introspect(const QString &) const override { return {}; }

    bool handleMessage(const QDBusMessage &call, const QDBusConnection &bus) override
    {
        if (call.interface() != "org.niti.v1.Credential"
            || call.member() != m_method
            || !call.arguments().isEmpty())
            return false;
        if (delay) {
            call.setDelayedReply(true);
            pending = call;
            return true;
        }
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
    void rejectsLateSnapshot_data()
    {
        QTest::addColumn<bool>("managed");
        QTest::addColumn<bool>("reacquire");
        QTest::newRow("labels-replaced") << false << false;
        QTest::newRow("labels-reacquired") << false << true;
        QTest::newRow("managed-replaced") << true << false;
        QTest::newRow("managed-reacquired") << true << true;
    }

    void rejectsLateSnapshot()
    {
        QFETCH(bool, managed);
        QFETCH(bool, reacquire);
        const auto address = privateAddress();
        QVERIFY(!address.isEmpty());
        const auto tag = QString::fromLatin1(QTest::currentDataTag());
        auto first = QDBusConnection::connectToBus(address, tag + "-first");
        auto second = QDBusConnection::connectToBus(address, tag + "-second");
        auto bus = QDBusConnection::connectToBus(address, tag + "-client");
        qDBusRegisterMetaType<QList<QVariantMap>>();
        const QString method = managed ? "ListManagedTrustCandidates" : "ListTrustAnchors";
        CredentialDouble oldOwner(method), replacement(method);
        oldOwner.delay = true;
        replacement.answer = oldOwner.answer = managed
            ? QVariant::fromValue(QList<QVariantMap>{}) : QVariant::fromValue(QStringList{});
        QVERIFY(first.registerVirtualObject("/org/niti/v1", &oldOwner));
        QVERIFY(second.registerVirtualObject("/org/niti/v1", &replacement));
        QVERIFY(first.registerService("org.niti.v1"));
        const auto cleanup = qScopeGuard([&] {
            first.unregisterService("org.niti.v1");
            second.unregisterService("org.niti.v1");
        });
        TrustClient client(bus);
        QList<bool> results;
        const auto refresh = [&] {
            auto record = [&](const auto &, bool available) { results.append(available); };
            if (managed)
                client.refreshManaged(record);
            else
                client.refresh(record);
        };
        refresh();
        QTRY_VERIFY(oldOwner.pending.has_value());
        QVERIFY(first.unregisterService("org.niti.v1"));
        QVERIFY(second.registerService("org.niti.v1"));
        if (reacquire) {
            QVERIFY(second.unregisterService("org.niti.v1"));
            QVERIFY(first.registerService("org.niti.v1"));
        }
        QVERIFY(first.send(oldOwner.pending->createReply(oldOwner.answer)));
        QTRY_COMPARE(results.size(), 1);
        QVERIFY(!results.first());
        oldOwner.delay = false;
        refresh();
        QTRY_COMPARE(results.size(), 2);
        QVERIFY(results.last());
    }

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
