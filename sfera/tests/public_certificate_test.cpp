#include "certificate.h"

#include <QFile>
#include <QTest>

class PublicCertificateTest : public QObject {
    Q_OBJECT

private slots:
    void initTestCase()
    {
        QFile fixture(QStringLiteral(SFERA_TEST_CA_PEM));
        QVERIFY(fixture.open(QIODevice::ReadOnly));
        pem = fixture.readAll();
        const auto lines = pem.trimmed().split('\n');
        for (qsizetype i = 1; i + 1 < lines.size(); ++i)
            der.append(lines[i].trimmed());
        der = QByteArray::fromBase64(der);
        QVERIFY(!der.isEmpty());
    }

    void pemAndDerIdentifyTheSameCertificate()
    {
        const auto expectedId = QByteArrayLiteral(
            "sha256:1fdc8ae486e5de0d35de46ef47d4c3490b4b593c2bc44907fc9d03afb248870a");
        auto spacedPem = pem;
        spacedPem.replace("\n", "\r\n");
        spacedPem = " \t\r\n" + spacedPem + " \t\r\n";
        auto crPem = pem;
        crPem.replace('\n', '\r');
        for (const auto &input : {pem, spacedPem, crPem, der}) {
            const auto certificate = SferaCertificate::parsePublicCertificate(input);
            QVERIFY(certificate.has_value());
            QCOMPARE(certificate->id, expectedId);
            QCOMPARE(certificate->der, der);
        }
    }

    void rejectsOtherObjectsAndTrailingData()
    {
        const QByteArray keyHeader = "-----BEGIN PRIVATE KEY-----\nAA==\n-----END PRIVATE KEY-----\n";
        const auto oneLinePem = QByteArrayLiteral("-----BEGIN CERTIFICATE-----")
            + der.toBase64() + "-----END CERTIFICATE-----";
        const auto overlappingMarkers = QByteArrayLiteral("-----BEGIN CERTIFICATE-----END CERTIFICATE-----");
        for (const auto &input : {pem + pem, pem + keyHeader, keyHeader, oneLinePem,
                                 overlappingMarkers, der + '\0', der + der, der.chopped(1)}) {
            QVERIFY(!SferaCertificate::parsePublicCertificate(input).has_value());
        }
    }

    void rejectsNonMinimalDerLength()
    {
        QVERIFY(der.startsWith(QByteArray::fromHex("3082")));
        auto ber = der;
        ber[1] = static_cast<char>(0x83);
        ber.insert(2, '\0');
        QVERIFY(!SferaCertificate::parsePublicCertificate(ber).has_value());
    }

    void rejectsNonMinimalLengthInIssuerName()
    {
        QCOMPARE(der.first(8).toHex(), QByteArray("3082031a30820202"));
        QCOMPARE(der.sliced(50, 2).toHex(), QByteArray("302d"));
        auto ber = der;
        ber[3] = 0x1b;
        ber[7] = 0x03;
        ber[51] = static_cast<char>(0x81);
        ber.insert(52, '\x2d');
        QVERIFY(!SferaCertificate::parsePublicCertificate(ber).has_value());
    }

    void rejectsUnsortedMultiValuedIssuerRdn()
    {
        QCOMPARE(der.first(8).toHex(), QByteArray("3082031a30820202"));
        QCOMPARE(der.sliced(50, 6).toHex(), QByteArray("302d311c301a"));
        QCOMPARE(der.sliced(82, 4).toHex(), QByteArray("310d300b"));
        const auto cn = der.sliced(54, 28);
        const auto organization = der.sliced(84, 13);

        auto certificate = der;
        certificate[3] = 0x18;
        certificate[7] = 0x00;
        const auto head = QByteArray::fromHex("302b3129");
        certificate.replace(50, 47, head + organization + cn);
        QVERIFY(SferaCertificate::parsePublicCertificate(certificate).has_value());

        certificate.replace(50, 45, head + cn + organization);
        QVERIFY(!SferaCertificate::parsePublicCertificate(certificate).has_value());
    }

    void rejectsOversizeInputEvenWithAValidPemBlock()
    {
        auto oversized = pem;
        oversized.resize(16 * 1024 * 1024 + 1, ' ');
        QVERIFY(!SferaCertificate::parsePublicCertificate(oversized).has_value());
    }

private:
    QByteArray pem, der;
};

QTEST_APPLESS_MAIN(PublicCertificateTest)
#include "public_certificate_test.moc"
