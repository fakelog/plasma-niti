import QtQuick
import QtQuick.Controls as QQC2

// A switch whose state is never its own: `checked` always mirrors the link state
// the adapter reports. User interaction only raises an intent,
// then the binding is restored so the next authoritative refresh re-syncs the
// switch — including when the action fails and the daemon's state does not change.
QQC2.Switch {
    id: control

    // One entry of backendData.links, or null when no such link is reported.
    property var link: null

    // The state the user asked for; the adapter's answer is what `checked` shows.
    signal toggleRequested(bool up)

    readonly property string linkState: link ? String(link.state || "").toLowerCase() : ""
    readonly property bool linkUp: linkState === "connected"

    visible: link !== null
    checked: linkUp

    onToggled: {
        // Interacting with the switch replaced the binding, so the value the
        // user produced is taken first and the binding is restored at once:
        // every later backendData change must reach the switch again.
        const desired = checked;
        checked = Qt.binding(function () {
            return control.linkUp;
        });
        // A request goes out only when the intent differs from what the adapter
        // already reports, so a re-emitted toggled() cannot become an action loop.
        if (desired !== control.linkUp) {
            control.toggleRequested(desired);
        }
    }
}
