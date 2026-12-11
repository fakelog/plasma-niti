import QtQuick
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import org.kde.plasma.plasmoid

Item {
    id: root

    property var plasmoidItem: null

    Layout.minimumWidth: Kirigami.Units.iconSizes.small
    Layout.minimumHeight: Kirigami.Units.iconSizes.small

    readonly property bool isOnline: Boolean(plasmoidItem && plasmoidItem.isOnline)
    readonly property bool vpnEstablished: Boolean(plasmoidItem && plasmoidItem.vpnEstablishedCount > 0)

    readonly property string iconName: {
        if (vpnEstablished && isOnline) return "network-vpn";
        return plasmoidItem ? plasmoidItem.calculatedIcon : "network-offline";
    }

    Kirigami.Icon {
        anchors.fill: parent
        anchors.margins: Kirigami.Units.smallSpacing / 2
        source: root.iconName
        active: mouseArea.containsMouse
    }

    MouseArea {
        id: mouseArea
        anchors.fill: parent
        hoverEnabled: true
        cursorShape: Qt.PointingHandCursor

        property bool wasExpanded: false

        onPressed: mouse => {
            if (root.plasmoidItem) {
                wasExpanded = root.plasmoidItem.expanded;
            }
        }

        onClicked: mouse => {
            if (root.plasmoidItem) {
                root.plasmoidItem.expanded = !wasExpanded;
            }
        }
    }
}
