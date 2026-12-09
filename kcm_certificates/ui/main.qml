import QtQuick
import QtQuick.Layouts
import QtQuick.Controls as QQC2
import QtQuick.Dialogs as QtDialogs
import org.kde.kirigami as Kirigami
import org.kde.kquickcontrolsaddons as KQuickControlsAddons

Kirigami.Page {
    id: root

    title: i18n("Certificates & Trust")
    Kirigami.Theme.colorSet: Kirigami.Theme.Window

    implicitWidth: Kirigami.Units.gridUnit * 60
    implicitHeight: Kirigami.Units.gridUnit * 34

    readonly property var personalCerts: (typeof kcm !== "undefined" && kcm.personalCertificates) ? kcm.personalCertificates : []
    readonly property var caCerts: (typeof kcm !== "undefined" && kcm.caCertificates) ? kcm.caCertificates : []
    readonly property var trustAnchors: (typeof kcm !== "undefined" && kcm.trustAnchors) ? kcm.trustAnchors : []
    readonly property bool busy: (typeof kcm !== "undefined" && kcm.busy) || false

    property string selectedId: ""
    property var selectedCert: null

    readonly property bool selectedIsTrusted: {
        if (!selectedCert) {
            return false;
        }
        for (let i = 0; i < trustAnchors.length; i++) {
            if (trustAnchors[i].id === selectedCert.id) {
                return true;
            }
        }
        return false;
    }

    property string pendingImportFile: ""

    KQuickControlsAddons.Clipboard {
        id: clipboard
    }

    function formatDate(iso) {
        if (!iso) {
            return "";
        }
        const d = new Date(iso);
        return isNaN(d.getTime()) ? iso.replace("T", " ") : Qt.formatDate(d, "yyyy-MM-dd");
    }

    function commonName(dn) {
        if (!dn) {
            return "";
        }
        const fields = dn.split(",");
        for (let i = 0; i < fields.length; i++) {
            const field = fields[i].trim();
            if (field.startsWith("CN=")) {
                return field.substring(3);
            }
        }
        return dn;
    }

    function select(cert) {
        root.selectedId = cert.id;
        root.selectedCert = cert;
    }

    function importFile(url) {
        root.pendingImportFile = url.toString();
        if (/\.(p12|pfx)$/i.test(url.toString())) {
            passwordDialog.open();
        } else {
            root.doImport("");
        }
    }

    function doImport(password) {
        if (root.pendingImportFile.length === 0) {
            return;
        }
        if (typeof kcm !== "undefined") {
            kcm.importCertificate(root.pendingImportFile, password);
        }
        root.pendingImportFile = "";
    }

    header: Kirigami.InlineMessage {
        position: Kirigami.InlineMessage.Header
        visible: (typeof kcm !== "undefined" && kcm.statusMessage.length > 0) || false
        text: (typeof kcm !== "undefined") ? kcm.statusMessage : ""
        type: (typeof kcm !== "undefined" && kcm.statusIsError) ? Kirigami.MessageType.Error : Kirigami.MessageType.Positive
        showCloseButton: true
        onVisibleChanged: {
            if (!visible && typeof kcm !== "undefined") {
                kcm.clearStatus();
            }
        }
    }

    Kirigami.PromptDialog {
        id: deleteDialog
        title: i18n("Delete certificate?")
        subtitle: root.selectedCert ? i18n("The certificate “%1” will be removed from Plasma Niti. This cannot be undone.", root.commonName(root.selectedCert.subject)) : ""
        standardButtons: Kirigami.Dialog.Ok | Kirigami.Dialog.Cancel
        onAccepted: {
            if (root.selectedCert && typeof kcm !== "undefined") {
                kcm.deleteCertificate(root.selectedCert.id);
                root.selectedId = "";
                root.selectedCert = null;
            }
        }
    }

    QtDialogs.FileDialog {
        id: fileDialog
        title: i18n("Import Certificate")
        fileMode: QtDialogs.FileDialog.OpenFile
        nameFilters: [
            i18n("Certificates (*.p12 *.pfx *.pem *.der)"),
            i18n("All files (*)")
        ]
        onAccepted: root.importFile(selectedFile)
    }

    Kirigami.PromptDialog {
        id: passwordDialog
        title: i18n("Certificate password")
        subtitle: i18n("This PKCS#12 file is protected. Enter its password. The password is passed to the backend only through its environment.")
        standardButtons: Kirigami.Dialog.NoButton
        showCloseButton: true

        customFooterActions: [
            Kirigami.Action {
                text: i18n("Import")
                icon.name: "document-import"
                onTriggered: {
                    root.doImport(passwordField.text);
                    passwordField.text = "";
                    passwordDialog.close();
                }
            },
            Kirigami.Action {
                text: i18n("Cancel")
                icon.name: "dialog-cancel"
                onTriggered: {
                    passwordField.text = "";
                    root.pendingImportFile = "";
                    passwordDialog.close();
                }
            }
        ]

        ColumnLayout {
            spacing: Kirigami.Units.smallSpacing

            Kirigami.PasswordField {
                id: passwordField
                Layout.fillWidth: true
                Layout.preferredWidth: Kirigami.Units.gridUnit * 20
                onAccepted: {
                    root.doImport(passwordField.text);
                    passwordField.text = "";
                    passwordDialog.close();
                }
            }

            QQC2.Label {
                text: i18n("Leave empty if the file is not password protected.")
                font: Kirigami.Theme.smallFont
                color: Kirigami.Theme.disabledTextColor
                wrapMode: Text.WordWrap
                Layout.fillWidth: true
            }
        }
    }

    RowLayout {
        anchors.fill: parent
        spacing: Kirigami.Units.largeSpacing

        ColumnLayout {
            Layout.fillHeight: true
            Layout.preferredWidth: Kirigami.Units.gridUnit * 18
            Layout.minimumWidth: Kirigami.Units.gridUnit * 14
            spacing: Kirigami.Units.smallSpacing

            Kirigami.Heading {
                text: i18n("Personal certificates")
                level: 3
            }

            QQC2.ScrollView {
                Layout.fillWidth: true
                Layout.fillHeight: true
                Kirigami.StyleHints.showFramedBackground: true
                clip: true

                ListView {
                    id: personalView
                    clip: true
                    boundsBehavior: Flickable.StopAtBounds
                    model: root.personalCerts

                    delegate: QQC2.ItemDelegate {
                        id: personalDelegate
                        required property var modelData
                        width: personalView.width
                        highlighted: root.selectedId === personalDelegate.modelData.id
                        onClicked: root.select(personalDelegate.modelData)

                        contentItem: RowLayout {
                            spacing: Kirigami.Units.smallSpacing

                            Kirigami.Icon {
                                source: "application-certificate"
                                Layout.preferredWidth: Kirigami.Units.iconSizes.medium
                                Layout.preferredHeight: Kirigami.Units.iconSizes.medium
                            }

                            ColumnLayout {
                                Layout.fillWidth: true
                                spacing: 1

                                QQC2.Label {
                                    text: personalDelegate.modelData.subject ? root.commonName(personalDelegate.modelData.subject) : ""
                                    elide: Text.ElideRight
                                    Layout.fillWidth: true
                                }

                                QQC2.Label {
                                    text: personalDelegate.modelData.has_private_key ? i18n("Private key available") : i18n("No private key")
                                    font: Kirigami.Theme.smallFont
                                    color: personalDelegate.highlighted ? Kirigami.Theme.highlightedTextColor : Kirigami.Theme.disabledTextColor
                                    elide: Text.ElideRight
                                    Layout.fillWidth: true
                                }
                            }

                            QQC2.Label {
                                visible: personalDelegate.modelData.expired
                                text: i18n("Expired")
                                font.pointSize: Kirigami.Theme.smallFont.pointSize
                                font.weight: Font.DemiBold
                                color: personalDelegate.highlighted ? Kirigami.Theme.highlightedTextColor : Kirigami.Theme.negativeTextColor
                            }
                        }
                    }

                    Kirigami.PlaceholderMessage {
                        anchors.centerIn: parent
                        width: parent.width - Kirigami.Units.largeSpacing * 2
                        visible: personalView.count === 0
                        icon.name: "application-certificate"
                        text: i18n("No personal certificates")
                        explanation: i18n("Import a PKCS#12, PEM or DER file to add one.")
                    }
                }
            }

            Kirigami.Heading {
                text: i18n("CA certificates")
                level: 3
            }

            QQC2.ScrollView {
                Layout.fillWidth: true
                Layout.fillHeight: true
                Kirigami.StyleHints.showFramedBackground: true
                clip: true

                ListView {
                    id: caView
                    clip: true
                    boundsBehavior: Flickable.StopAtBounds
                    model: root.caCerts

                    delegate: QQC2.ItemDelegate {
                        id: caDelegate
                        required property var modelData
                        width: caView.width
                        highlighted: root.selectedId === caDelegate.modelData.id
                        onClicked: root.select(caDelegate.modelData)

                        contentItem: RowLayout {
                            spacing: Kirigami.Units.smallSpacing

                            Kirigami.Icon {
                                source: "application-x-pkcs12"
                                Layout.preferredWidth: Kirigami.Units.iconSizes.medium
                                Layout.preferredHeight: Kirigami.Units.iconSizes.medium
                            }

                            ColumnLayout {
                                Layout.fillWidth: true
                                spacing: 1

                                QQC2.Label {
                                    text: caDelegate.modelData.subject ? root.commonName(caDelegate.modelData.subject) : ""
                                    elide: Text.ElideRight
                                    Layout.fillWidth: true
                                }

                                QQC2.Label {
                                    text: i18nc("Certificate validity end date", "Valid until %1", root.formatDate(caDelegate.modelData.not_after))
                                    font: Kirigami.Theme.smallFont
                                    color: caDelegate.highlighted ? Kirigami.Theme.highlightedTextColor : Kirigami.Theme.disabledTextColor
                                    elide: Text.ElideRight
                                    Layout.fillWidth: true
                                }
                            }

                            QQC2.Label {
                                visible: caDelegate.modelData.expired
                                text: i18n("Expired")
                                font.pointSize: Kirigami.Theme.smallFont.pointSize
                                font.weight: Font.DemiBold
                                color: caDelegate.highlighted ? Kirigami.Theme.highlightedTextColor : Kirigami.Theme.negativeTextColor
                            }
                        }
                    }

                    Kirigami.PlaceholderMessage {
                        anchors.centerIn: parent
                        width: parent.width - Kirigami.Units.largeSpacing * 2
                        visible: caView.count === 0
                        icon.name: "application-x-pkcs12"
                        text: i18n("No CA certificates")
                        explanation: i18n("CA certificates are imported from PKCS#12 chains or PEM bundles.")
                    }
                }
            }

            RowLayout {
                spacing: Kirigami.Units.smallSpacing

                QQC2.Button {
                    text: i18n("Import…")
                    icon.name: "view-certificate-import"
                    enabled: !root.busy
                    onClicked: fileDialog.open()
                }

                QQC2.ToolButton {
                    icon.name: "view-refresh"
                    display: QQC2.AbstractButton.IconOnly
                    enabled: !root.busy
                    QQC2.ToolTip.text: i18n("Refresh")
                    QQC2.ToolTip.visible: hovered
                    onClicked: {
                        if (typeof kcm !== "undefined") {
                            kcm.refresh();
                        }
                    }
                }

                Item {
                    Layout.fillWidth: true
                }
            }
        }

        QQC2.ScrollView {
            Layout.fillWidth: true
            Layout.fillHeight: true
            contentWidth: availableWidth
            clip: true

            ColumnLayout {
                width: parent.width
                spacing: Kirigami.Units.largeSpacing

                Kirigami.PlaceholderMessage {
                    Layout.fillWidth: true
                    Layout.topMargin: Kirigami.Units.gridUnit * 6
                    visible: root.selectedCert === null
                    icon.name: "preferences-security"
                    text: i18n("Select a certificate")
                    explanation: i18n("Choose a certificate on the left to view its details and manage its trust.")
                }

                ColumnLayout {
                    Layout.fillWidth: true
                    Layout.leftMargin: Kirigami.Units.largeSpacing
                    Layout.rightMargin: Kirigami.Units.largeSpacing
                    Layout.topMargin: Kirigami.Units.largeSpacing
                    spacing: Kirigami.Units.largeSpacing
                    visible: root.selectedCert !== null

                    RowLayout {
                        Layout.fillWidth: true
                        spacing: Kirigami.Units.largeSpacing

                        Kirigami.Icon {
                            source: "application-certificate"
                            Layout.preferredWidth: Kirigami.Units.iconSizes.huge
                            Layout.preferredHeight: Kirigami.Units.iconSizes.huge
                        }

                        ColumnLayout {
                            Layout.fillWidth: true
                            spacing: Kirigami.Units.smallSpacing

                            RowLayout {
                                spacing: Kirigami.Units.smallSpacing

                                QQC2.Label {
                                    text: root.selectedCert ? root.commonName(root.selectedCert.subject) : ""
                                    font.pointSize: Kirigami.Theme.defaultFont.pointSize * 1.3
                                    font.weight: Font.Bold
                                    elide: Text.ElideRight
                                    Layout.fillWidth: true
                                }

                                Kirigami.Badge {
                                    visible: root.selectedCert !== null && root.selectedCert.expired
                                    text: i18n("Expired")
                                    type: Kirigami.Badge.Type.Error
                                }

                                Kirigami.Badge {
                                    visible: root.selectedIsTrusted
                                    text: i18n("Trusted CA")
                                    type: Kirigami.Badge.Type.Positive
                                }
                            }

                            QQC2.Label {
                                text: root.selectedCert ? (root.selectedCert.kind === "ca" ? i18n("CA certificate") : i18n("Personal certificate")) : ""
                                font: Kirigami.Theme.smallFont
                                elide: Text.ElideRight
                                Layout.fillWidth: true
                            }
                        }

                        QQC2.Button {
                            text: i18n("Delete…")
                            icon.name: "edit-delete"
                            enabled: !root.busy
                            Layout.alignment: Qt.AlignTop
                            onClicked: deleteDialog.open()
                        }
                    }

                    Kirigami.FormLayout {
                        Layout.fillWidth: true

                        QQC2.Label {
                            Kirigami.FormData.label: i18n("Subject:")
                            text: root.selectedCert ? root.selectedCert.subject : ""
                            wrapMode: Text.WrapAnywhere
                            Layout.fillWidth: true
                        }

                        QQC2.Label {
                            Kirigami.FormData.label: i18n("Issuer:")
                            text: root.selectedCert ? root.selectedCert.issuer : ""
                            wrapMode: Text.WrapAnywhere
                            Layout.fillWidth: true
                        }

                        RowLayout {
                            Kirigami.FormData.label: i18n("Serial:")
                            spacing: Kirigami.Units.smallSpacing

                            QQC2.Label {
                                text: root.selectedCert ? root.selectedCert.serial : ""
                                font.family: "monospace"
                                wrapMode: Text.WrapAnywhere
                                Layout.fillWidth: true
                            }

                            QQC2.ToolButton {
                                icon.name: "edit-copy"
                                display: QQC2.AbstractButton.IconOnly
                                QQC2.ToolTip.text: i18n("Copy serial number")
                                QQC2.ToolTip.visible: hovered
                                onClicked: clipboard.content = root.selectedCert ? root.selectedCert.serial : ""
                            }
                        }

                        RowLayout {
                            Kirigami.FormData.label: i18n("Valid:")
                            spacing: Kirigami.Units.smallSpacing

                            QQC2.Label {
                                text: root.selectedCert
                                    ? i18nc("Certificate validity period, from date to date", "%1 to %2",
                                            root.formatDate(root.selectedCert.not_before),
                                            root.formatDate(root.selectedCert.not_after))
                                    : ""
                            }
                        }

                        RowLayout {
                            Kirigami.FormData.label: i18n("Subject Alternative Names:")
                            visible: root.selectedCert && root.selectedCert.san && root.selectedCert.san.length > 0
                            spacing: Kirigami.Units.smallSpacing

                            QQC2.Label {
                                text: (root.selectedCert && root.selectedCert.san) ? root.selectedCert.san.join(", ") : ""
                                wrapMode: Text.WrapAnywhere
                                Layout.fillWidth: true
                            }
                        }

                        QQC2.Label {
                            Kirigami.FormData.label: i18n("Extended Key Usage:")
                            visible: root.selectedCert && root.selectedCert.eku && root.selectedCert.eku.length > 0
                            text: (root.selectedCert && root.selectedCert.eku) ? root.selectedCert.eku.join(", ") : ""
                            wrapMode: Text.WrapAnywhere
                            Layout.fillWidth: true
                        }

                        RowLayout {
                            Kirigami.FormData.label: i18n("SHA-256 fingerprint:")
                            spacing: Kirigami.Units.smallSpacing

                            QQC2.Label {
                                text: root.selectedCert ? root.selectedCert.id.replace(/^sha256:/, "") : ""
                                font.family: "monospace"
                                wrapMode: Text.WrapAnywhere
                                Layout.fillWidth: true
                            }

                            QQC2.ToolButton {
                                icon.name: "edit-copy"
                                display: QQC2.AbstractButton.IconOnly
                                QQC2.ToolTip.text: i18n("Copy fingerprint")
                                QQC2.ToolTip.visible: hovered
                                onClicked: clipboard.content = root.selectedCert ? root.selectedCert.id : ""
                            }
                        }

                        RowLayout {
                            Kirigami.FormData.label: i18n("Private key:")
                            spacing: Kirigami.Units.smallSpacing

                            Kirigami.Icon {
                                source: (root.selectedCert && root.selectedCert.has_private_key) ? "object-locked" : "object-unlocked"
                                Layout.preferredWidth: Kirigami.Units.iconSizes.small
                                Layout.preferredHeight: Kirigami.Units.iconSizes.small
                            }

                            QQC2.Label {
                                text: (root.selectedCert && root.selectedCert.has_private_key)
                                    ? i18n("A matching private key is stored")
                                    : i18n("No matching private key — VPN certificates need one")
                            }
                        }

                        QQC2.Label {
                            Kirigami.FormData.label: i18n("File:")
                            text: root.selectedCert ? root.selectedCert.file : ""
                            font.family: "monospace"
                            elide: Text.ElideMiddle
                            Layout.fillWidth: true
                        }
                    }

                    Kirigami.Separator {
                        Layout.fillWidth: true
                    }

                    Kirigami.Heading {
                        text: i18n("System trust")
                        level: 3
                    }

                    Kirigami.InlineMessage {
                        Layout.fillWidth: true
                        visible: true
                        type: Kirigami.MessageType.Warning
                        text: i18n("Importing a certificate only adds it to Plasma Niti. It does not make it a trusted CA: applications and VPNs trust a CA only after it is added to the system trust store below.")
                    }

                    RowLayout {
                        Layout.fillWidth: true
                        spacing: Kirigami.Units.smallSpacing

                        QQC2.Button {
                            text: i18n("Add Selected CA to System Trust")
                            icon.name: "view-certificate-add"
                            enabled: !root.busy && root.selectedCert !== null && root.selectedCert.kind === "ca" && !root.selectedIsTrusted
                            onClicked: {
                                if (typeof kcm !== "undefined" && root.selectedCert) {
                                    kcm.addToTrust(root.selectedCert.id);
                                }
                            }
                        }

                        Item {
                            Layout.fillWidth: true
                        }
                    }

                    QQC2.Label {
                        Layout.fillWidth: true
                        visible: root.selectedCert !== null && root.selectedCert.kind !== "ca"
                        text: i18n("Only CA certificates can be added to the system trust store. This is a personal certificate.")
                        font: Kirigami.Theme.smallFont
                        color: Kirigami.Theme.disabledTextColor
                        wrapMode: Text.WordWrap
                    }

                    Kirigami.Heading {
                        Layout.fillWidth: true
                        text: i18n("System trust anchors")
                        level: 4
                    }

                    QQC2.ScrollView {
                        Layout.fillWidth: true
                        Layout.preferredHeight: anchorsView.contentHeight > 0
                            ? Math.min(anchorsView.contentHeight + 2, Kirigami.Units.gridUnit * 10)
                            : Kirigami.Units.gridUnit * 4
                        Layout.bottomMargin: Kirigami.Units.largeSpacing
                        Kirigami.StyleHints.showFramedBackground: true
                        clip: true

                        ListView {
                            id: anchorsView
                            clip: true
                            boundsBehavior: Flickable.StopAtBounds
                            model: root.trustAnchors

                            delegate: QQC2.ItemDelegate {
                                id: anchorDelegate
                                required property var modelData
                                width: anchorsView.width

                                contentItem: RowLayout {
                                    spacing: Kirigami.Units.smallSpacing

                                    Kirigami.Icon {
                                        source: "security-high"
                                        Layout.preferredWidth: Kirigami.Units.iconSizes.smallMedium
                                        Layout.preferredHeight: Kirigami.Units.iconSizes.smallMedium
                                    }

                                    ColumnLayout {
                                        Layout.fillWidth: true
                                        spacing: 1

                                        QQC2.Label {
                                            text: anchorDelegate.modelData.label
                                            elide: Text.ElideRight
                                            Layout.fillWidth: true
                                        }

                                        QQC2.Label {
                                            text: anchorDelegate.modelData.id
                                            font: Kirigami.Theme.smallFont
                                            color: Kirigami.Theme.disabledTextColor
                                            elide: Text.ElideMiddle
                                            Layout.fillWidth: true
                                        }
                                    }

                                    QQC2.ToolButton {
                                        icon.name: "list-remove"
                                        display: QQC2.AbstractButton.IconOnly
                                        enabled: !root.busy
                                        QQC2.ToolTip.text: i18n("Remove from system trust")
                                        QQC2.ToolTip.visible: hovered
                                        onClicked: {
                                            if (typeof kcm !== "undefined") {
                                                kcm.removeFromTrust(anchorDelegate.modelData.id);
                                            }
                                        }
                                    }
                                }
                            }

                            Kirigami.PlaceholderMessage {
                                anchors.centerIn: parent
                                width: parent.width - Kirigami.Units.largeSpacing * 2
                                visible: anchorsView.count === 0
                                icon.name: "security-medium"
                                text: i18n("No system trust anchors")
                                explanation: i18n("Plasma Niti has not added any CA to the system trust store yet.")
                            }
                        }
                    }
                }
            }
        }
    }
}
