#include "client.cpp"
#include "trust_test_bus.h"

#include <QDBusMetaType>
#include <QDBusVirtualObject>
#include <QScopeGuard>
#include <QTest>

namespace {
class ReadOnlyTrust : public QDBusVirtualObject {
public:
    QStringList labels;
    QList<QVariantMap> candidates;
    QString error;
    QStringList unexpected;

    QString introspect(const QString &) const override { return {}; }

    bool handleMessage(const QDBusMessage &call, const QDBusConnection &bus) override
    {
        const auto method = call.member();
        if (call.interface() != "org.niti.v1.Credential" || !call.arguments().isEmpty()
            || (method != "ListTrustAnchors" && method != "ListManagedTrustCandidates")) {
            unexpected.append(method);
            return false;
        }
        if (!error.isEmpty())
            return bus.send(call.createErrorReply(error, "fixture"));
        return bus.send(call.createReply(method == "ListTrustAnchors"
            ? QVariant::fromValue(labels) : QVariant::fromValue(candidates)));
    }
};

class TrustPanelTest : public QObject {
    Q_OBJECT
private slots:
    void ownerChangeRefreshesBothListsWithoutRetryingUnknownResult()
    {
        const auto address = privateAddress();
        QVERIFY(!address.isEmpty());
        QCOMPARE(qEnvironmentVariable("DBUS_SYSTEM_BUS_ADDRESS"), address);
        qDBusRegisterMetaType<QList<QVariantMap>>();
        auto first = QDBusConnection::connectToBus(address, "first");
        auto second = QDBusConnection::connectToBus(address, "second");
        ReadOnlyTrust oldOwner, replacement;
        oldOwner.labels = {"Old CA"};
        oldOwner.candidates = {{{"credential_id", "sha256:" + QString(64, 'a')},
                                {"subject", "Old CA"}, {"issuer", "Old CA"},
                                {"source_available", false}, {"managed_anchor", true}}};
        QVERIFY(first.registerVirtualObject("/org/niti/v1", &oldOwner));
        QVERIFY(second.registerVirtualObject("/org/niti/v1", &replacement));
        QVERIFY(first.registerService("org.niti.v1"));
        TrustPanel panel(nullptr);
        panel.activate();
        QTRY_COMPARE(panel.m_anchors->count(), 1);
        QTRY_COMPARE(panel.m_candidates->rowCount(), 1);
        QCOMPARE(panel.m_anchors->item(0)->text(), "Old CA");
        QCOMPARE(panel.m_candidates->item(0, 0)->text(), "Old CA");
        for (auto result : {TrustClient::Outcome::Denied, TrustClient::Outcome::Unavailable}) {
            panel.finishTrust(panel.m_refreshGeneration, result);
            QCOMPARE(panel.m_candidates->item(0, 3)->text(), text("Via Niti\nSystem-wide"));
            QCOMPARE(panel.m_anchors->item(0)->text(), "Old CA");
        }
        panel.finishTrust(panel.m_refreshGeneration, TrustClient::Outcome::Unknown);
        const auto warning = panel.m_writeStatus->text();
        QVERIFY(warning.startsWith("The result is unknown."));
        QVERIFY(first.unregisterService("org.niti.v1"));
        QTRY_COMPARE(panel.m_managedStatus->text(), text("Managed CA metadata is unavailable."));
        QCOMPARE(panel.m_systemStatus->text(), text("System trust is unavailable."));
        QCOMPARE(panel.m_candidates->rowCount(), 0);
        QCOMPARE(panel.m_anchors->count(), 0);
        QVERIFY(second.registerService("org.niti.v1"));
        QTRY_COMPARE(panel.m_systemStatus->text(), text("No system trust anchors found."));
        QTRY_COMPARE(panel.m_managedStatus->text(), text("No managed CA candidates or anchors found."));
        QCOMPARE(panel.m_writeStatus->text(), warning);
        replacement.error = "org.niti.error.ServiceUnavailable";
        panel.m_refresh->click();
        QTRY_VERIFY(panel.m_refresh->isEnabled());
        QCOMPARE(panel.m_managedStatus->text(), text("Managed CA metadata is unavailable."));
        QCOMPARE(panel.m_writeStatus->text(), warning);
        replacement.error.clear();
        replacement.labels = {"New CA"};
        panel.m_refresh->click();
        QTRY_VERIFY(panel.m_refresh->isEnabled());
        QCOMPARE(panel.m_anchors->count(), 1);
        QCOMPARE(panel.m_anchors->item(0)->text(), "New CA");
        QVERIFY(panel.m_writeStatus->text().isEmpty());
        QVERIFY(oldOwner.unexpected.isEmpty());
        QVERIFY(replacement.unexpected.isEmpty());
    }

    void managedCandidateDisclosesIdAndScope()
    {
        const auto address = privateAddress();
        QVERIFY(!address.isEmpty());
        qDBusRegisterMetaType<QList<QVariantMap>>();
        auto server = QDBusConnection::connectToBus(address, "disclosure");
        QVERIFY(server.isConnected());
        const auto release = qScopeGuard([&] { server.unregisterService("org.niti.v1"); });
        ReadOnlyTrust fixture;
        const auto managedId = QStringLiteral("sha256:") + QString(64, 'b');
        const auto anchorId = QStringLiteral("sha256:") + QString(64, 'c');
        fixture.labels = {"System Root"};
        fixture.candidates = {
            {{"credential_id", managedId}, {"subject", "Managed CA"}, {"issuer", "Managed Issuer"},
             {"source_available", true}, {"managed_anchor", false}},
            {{"credential_id", anchorId}, {"subject", "Anchor CA"}, {"issuer", "Anchor Issuer"},
             {"source_available", false}, {"managed_anchor", true}},
        };
        QVERIFY(server.registerVirtualObject("/org/niti/v1", &fixture));
        QVERIFY(server.registerService("org.niti.v1"));
        TrustPanel panel(nullptr);
        panel.show();
        panel.activate();
        QTRY_COMPARE(panel.m_candidates->rowCount(), 2);
        QTRY_COMPARE(panel.m_anchors->count(), 1);
        QCOMPARE(panel.m_candidates->item(0, 3)->text(), text("Not added\nvia Niti"));
        QCOMPARE(panel.m_candidates->item(1, 3)->text(), text("Via Niti\nSystem-wide"));

        panel.m_candidates->selectRow(0);
        QTRY_VERIFY(panel.m_summary->isVisible());
        QCOMPARE(panel.m_id->text(), managedId);
        QVERIFY(panel.m_id->isHidden());
        QVERIFY(panel.m_add->isVisible() && panel.m_add->isEnabled());
        QVERIFY(!panel.m_remove->isVisible());
        auto *disclosure = panel.findChild<QToolButton *>(QStringLiteral("trustIdDisclosure"));
        QVERIFY(disclosure && disclosure->isVisible());
        disclosure->click();
        QVERIFY(!panel.m_id->isHidden());
        QCOMPARE(panel.m_id->text(), managedId);

        panel.m_candidates->selectRow(1);
        QTRY_COMPARE(panel.m_id->text(), anchorId);
        QVERIFY(panel.m_remove->isVisible() && panel.m_remove->isEnabled());
        QVERIFY(!panel.m_add->isVisible());

        panel.m_anchors->setCurrentRow(0);
        QTRY_VERIFY(panel.m_anchors->currentItem()->isSelected());
        QVERIFY(!panel.m_summary->isVisible());
        QCOMPARE(panel.m_state->text(),
                 text("System trust anchor · Read only. Only the label is available."));
        QCOMPARE(panel.m_anchors->editTriggers(), QAbstractItemView::NoEditTriggers);
        QCOMPARE(panel.m_title->text(), QStringLiteral("System Root"));
        QVERIFY(fixture.unexpected.isEmpty());
    }
};
}

QTEST_MAIN(TrustPanelTest)
#include "trust_panel_test.moc"
