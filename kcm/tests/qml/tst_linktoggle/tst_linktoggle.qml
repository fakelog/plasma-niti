import QtQuick
import QtTest

// Drives kcm/ui/LinkToggle.qml against fake backendData entries: no D-Bus, no
// network, no window. The switch must always end up showing the state the fake
// reports, whatever the user did in between.
TestCase {
    id: testCase
    name: "LinkToggle"
    when: windowShown

    property var wifiLink: null

    // The component under test is kcm/ui/LinkToggle.qml; the runner substitutes
    // its path, so the check never needs the file installed as a module.
    property string componentPath: "@COMPONENT_PATH@"

    function makeLink(state) {
        return { "name": "wlan0", "type": "wlan", "state": state, "carrier": true };
    }

    function makeToggle() {
        const component = Qt.createComponent(componentPath);
        verify(component.status === Component.Ready, component.errorString());
        const toggle = createTemporaryObject(component, testCase, { link: testCase.wifiLink });
        verify(toggle !== null);
        return toggle;
    }

    // In main.qml `link:` is a binding that fires on every backendData refresh;
    // each fake reply is a fresh object, so assigning one models that refresh.
    function report(toggle, state) {
        toggle.link = makeLink(state);
    }

    function test_checkedFollowsReportedState() {
        wifiLink = makeLink("Disconnected");
        const toggle = makeToggle();
        compare(toggle.checked, false);

        report(toggle, "Connected");
        compare(toggle.checked, true);

        // `state` is the closed lifecycle set (§4.12 (4)); an intermediate value
        // is not "up", and a provider word is not a lifecycle value at all.
        report(toggle, "Connecting");
        compare(toggle.checked, false);

        report(toggle, "routable");
        compare(toggle.checked, false);

        report(toggle, "Disconnected");
        compare(toggle.checked, false);
    }

    // The defect: after a user toggle the binding was gone, so a daemon answer
    // that did not change (AuthRequired/NotFound, or an unchanged state) never
    // restored the switch and it kept claiming the opposite of the truth.
    function test_checkedSurvivesFailedAction() {
        wifiLink = makeLink("Disconnected");
        const toggle = makeToggle();
        compare(toggle.checked, false);

        let requested = [];
        toggle.toggleRequested.connect(function (up) { requested.push(up); });

        // The user asks for "up" while the daemon still reports down.
        toggle.checked = true;
        toggle.toggled();
        compare(requested.length, 1);
        compare(requested[0], true);
        // The switch is already back to the reported state, not the wish.
        compare(toggle.checked, false);

        // The action failed, so backendData is re-read with the same value; the
        // binding must still deliver it.
        report(toggle, "Disconnected");
        compare(toggle.checked, false);

        // And a later genuine change is still observed.
        report(toggle, "Connected");
        compare(toggle.checked, true);
    }

    function test_noActionLoop() {
        wifiLink = makeLink("Connected");
        const toggle = makeToggle();
        compare(toggle.checked, true);

        let requested = [];
        toggle.toggleRequested.connect(function (up) { requested.push(up); });

        // A re-emitted toggled() while the intent matches the reported state is
        // not a new request.
        toggle.toggled();
        compare(requested.length, 0);

        toggle.checked = false;
        toggle.toggled();
        compare(requested.length, 1);
        compare(requested[0], false);

        // Repeating the same interaction idempotently produces no second request.
        toggle.toggled();
        compare(requested.length, 1);
    }

    function test_hiddenWithoutLink() {
        wifiLink = null;
        const toggle = makeToggle();
        compare(toggle.visible, false);
        compare(toggle.checked, false);
    }
}
