import QtQuick
import QtTest
import "observation" as Kcm

TestCase {
    name: "VpnObservation"
    when: windowShown
    width: 480
    height: 360
    visible: true

    QtObject {
        id: fixture
        property bool vpnObservationSupported: true
        property string vpnObservationReference: ""
        property string vpnObservationStatus: ""
        property int calls: 0
        readonly property bool canObserveVpn: vpnObservationSupported
            && vpnObservationReference === "admin-id" && vpnObservationStatus !== "loading"
        function observeVpn() {
            ++calls
            vpnObservationStatus = "loading"
        }
        onVpnObservationReferenceChanged: vpnObservationStatus = ""
    }

    Kcm.NetworkPage.ObservationForm {
        id: form
        width: parent.width
        source: fixture
        function i18n(text) { return text }
    }

    function test_explicit_snapshot() {
        const field = findChild(form, "observationReference")
        const check = findChild(form, "observeOnce")
        const result = findChild(form, "observationResult")
        compare(field.text, "")
        verify(!check.enabled)
        field.text = "admin-id"
        verify(check.enabled)
        compare(fixture.calls, 0)
        mouseClick(check)
        compare(fixture.calls, 1)
        verify(!check.enabled)
        fixture.vpnObservationStatus = "Installed"
        verify(result.text.includes("Installed") && result.text.toLowerCase().includes("snapshot"))
        fixture.vpnObservationStatus = "Absent"
        verify(result.text.includes("Absent") && result.text.toLowerCase().includes("snapshot"))
        field.text = ""
        compare(result.text, "")
        const messages = []
        for (const status of ["denied", "unavailable", "invalidReference", "ambiguous",
                              "invalidResponse", "unsupported"]) {
            fixture.vpnObservationStatus = status
            verify(result.text.length > 0 && !messages.includes(result.text))
            messages.push(result.text)
        }
        fixture.vpnObservationSupported = false
        verify(!check.enabled)
        compare(fixture.calls, 1)
    }
}
