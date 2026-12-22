import QtQuick
import QtQuick.Layouts
import QtQuick.Controls as QQC2
import org.kde.kirigami as Kirigami
import org.kde.plasma.components as PC3

QQC2.Frame {
    id: card

    required property string title
    required property string subtitle
    required property string iconName
    property string actionText: ""
    property string actionIcon: ""
    property string description: ""
    property bool toggle: false
    property bool connected: false
    property bool busy: false
    signal activated()

    Layout.fillWidth: true
    padding: 0

    contentItem: QQC2.ItemDelegate {
        id: button
        padding: Kirigami.Units.largeSpacing * 1.5
        enabled: !card.busy
        Accessible.name: [card.title, card.subtitle, card.actionText, card.description].filter(Boolean).join(", ")
        onClicked: card.activated()

        contentItem: ColumnLayout {
            spacing: Kirigami.Units.largeSpacing

            RowLayout {
                Layout.fillWidth: true
                spacing: Kirigami.Units.largeSpacing

                Kirigami.Icon {
                    source: card.iconName
                    implicitWidth: Kirigami.Units.iconSizes.smallMedium
                    implicitHeight: implicitWidth
                }

                ColumnLayout {
                    Layout.fillWidth: true
                    spacing: Kirigami.Units.smallSpacing
                    PC3.Label {
                        Layout.fillWidth: true
                        text: card.title
                        textFormat: Text.PlainText
                        font.bold: true
                        elide: Text.ElideRight
                    }
                    PC3.Label {
                        Layout.fillWidth: true
                        text: card.subtitle
                        textFormat: Text.PlainText
                        font: Kirigami.Theme.smallFont
                        wrapMode: Text.Wrap
                        color: card.connected ? Kirigami.Theme.positiveTextColor : Kirigami.Theme.textColor
                    }
                }

                PC3.BusyIndicator {
                    visible: card.busy
                    running: visible
                    implicitWidth: Kirigami.Units.iconSizes.smallMedium
                    implicitHeight: implicitWidth
                }
                PC3.Switch {
                    id: vpnSwitch
                    visible: card.toggle && !card.busy
                    checked: card.connected
                    Accessible.name: card.title
                    onClicked: {
                        vpnSwitch.checked = Qt.binding(() => card.connected)
                        card.activated()
                    }
                }
                PC3.Label {
                    visible: !card.busy && card.actionText.length > 0
                    text: card.actionText
                    color: Kirigami.Theme.linkColor
                }
                Kirigami.Icon {
                    visible: !card.busy && card.actionIcon.length > 0
                    source: card.actionIcon
                    implicitWidth: Kirigami.Units.iconSizes.small
                    implicitHeight: implicitWidth
                }
            }
            Kirigami.Separator {
                visible: card.description.length > 0
                Layout.fillWidth: true
            }
            PC3.Label {
                visible: card.description.length > 0
                Layout.fillWidth: true
                text: card.description
                textFormat: Text.PlainText
                wrapMode: Text.Wrap
            }
        }
    }
}
