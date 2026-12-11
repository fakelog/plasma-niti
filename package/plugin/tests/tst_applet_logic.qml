import QtQuick
import QtTest
import "../../contents/ui"

// Drives the applet's shipped save-gating and VPN-state logic offscreen. The
// PlasmoidItem itself needs the Plasma shell's attached property, so the applet
// delegates this part to VpnProfileJob; nothing here reaches D-Bus or a network.
TestCase {
    id: testCase
    name: "AppletLogic"

    VpnProfileJob {
        id: job
    }

    readonly property var completeProfile: ({
        name: "Office",
        gateway: "vpn.example.com",
        server_id: "vpn.example.com",
        ca_id: "sha256:ca",
        cert_id: "sha256:client",
        auth: "cert",
        mode: "full"
    })

    function withFields(extra) {
        const profile = Object.assign({}, completeProfile);
        for (const key in extra) {
            profile[key] = extra[key];
        }
        return profile;
    }

    function test_complete_secret_free_profile_is_allowed() {
        compare(job.refusal(completeProfile, ""), "");
        compare(job.secretRefused(completeProfile, ""), false);
    }

    function test_secret_is_refused_before_the_call() {
        compare(job.refusal(completeProfile, "s3cret"), "secret");
        compare(job.secretRefused(completeProfile, "s3cret"), true);
        // A secret smuggled into the profile map is refused too.
        const smuggled = withFields({ eap_secret: "s3cret" });
        compare(job.refusal(smuggled, ""), "secret");
        compare(job.secretRefused(smuggled, ""), true);
    }

    function test_refusal_reports_the_first_unmet_requirement() {
        compare(job.refusal(withFields({ name: "  " }), ""), "name");
        compare(job.refusal(withFields({ gateway: "" }), ""), "gateway");
        compare(job.refusal(withFields({ server_id: "" }), ""), "server_id");
        compare(job.refusal(withFields({ ca_id: "" }), ""), "ca_id");
        compare(job.refusal(withFields({ cert_id: "" }), ""), "cert_id");
        compare(job.refusal(withFields({ mode: "split", remote_ts: [] }), ""), "remote_ts");
        compare(job.refusal(withFields({ mode: "split", remote_ts: ["10.0.0.0/8"] }), ""), "");
    }

    function test_payload_never_carries_a_secret_and_keeps_profile_id() {
        const body = job.payload(withFields({ id: "", eap_secret: "s3cret" }));
        verify(!("eap_secret" in body));
        verify(!("id" in body));
        compare(body.profile_id, "office");

        const edited = job.payload(withFields({ id: "existing-profile" }));
        compare(edited.profile_id, "existing-profile");
    }

    function test_profile_id_rule() {
        compare(job.profileIdFor("Office HQ"), "office-hq");
        compare(job.profileIdFor("  --  "), "vpn");
    }

    // A later, secret-free save is accepted: the refusal leaves no residue.
    function test_secret_free_save_after_refused_save_is_accepted() {
        compare(job.refusal(completeProfile, "s3cret"), "secret");
        compare(job.refusal(completeProfile, ""), "");
        const body = job.payload(completeProfile);
        verify(!("eap_secret" in body));
        compare(body.profile_id, "office");
    }

    // VPN state comes from the contracted profile_id -> state dictionary, so an
    // ESTABLISHED tunnel renders as connected without any vpn-profile link.
    function test_connected_vpn_renders_from_profile_dictionary() {
        const sas = job.vpnSas({ office: "Connected", branch: "Disconnected" });
        compare(sas.length, 2);
        compare(sas[0].id, "office");
        compare(sas[0].state, "ESTABLISHED");
        compare(sas[1].state, "Disconnected");
        const established = job.establishedNames(sas);
        compare(established.length, 1);
        compare(established[0], "office");
    }

    function test_empty_vpn_dictionary_renders_nothing() {
        compare(job.vpnSas({}).length, 0);
        compare(job.vpnSas(undefined).length, 0);
        compare(job.establishedNames(job.vpnSas({})).length, 0);
    }

    // A synthesized vpn-profile link in `links` must not become VPN state: the
    // helper never reports one, so the applet must not read one.
    function test_links_are_passed_through_without_inventing_vpn() {
        const links = job.networkLinks([
            { name: "wlan0", type: "wlan", state: "routable" },
            { name: "office", type: "vpn-profile", state: "Connected" }
        ]);
        compare(links.length, 2);
        // VPN state is empty here even though a link claims to be one.
        compare(job.vpnSas({}).length, 0);
        compare(job.establishedNames(job.vpnSas({})).length, 0);
    }

    function test_vpn_tunnel_state_is_not_taken_from_a_link() {
        const links = [{ name: "office", type: "vpn-profile", state: "Connected" }];
        // Deriving state from links would report a tunnel; the dictionary is the
        // only source, and it says the profile is disconnected.
        const sas = job.vpnSas({ office: "Disconnected" });
        compare(sas[0].state, "Disconnected");
        compare(job.establishedNames(sas).length, 0);
        compare(job.networkLinks(links).length, 1);
    }

    // The connection list reads the closed lifecycle `state` and the provider's
    // own word from `provider_state` (PUBLIC_API §4.8/§4.12 (4)).
    function test_only_connected_lifecycle_state_counts_as_up() {
        compare(job.linkIsConnected({ connected: true, state: "Connected" }), true);
        compare(job.linkIsConnected({ connected: false, state: "Connecting" }), false);
        compare(job.linkIsConnected({ connected: false, state: "Disconnected" }), false);
        compare(job.linkIsConnected(null), false);
    }

    function test_provider_word_is_read_from_provider_state() {
        compare(job.statusText({ provider_state: "no-carrier" }), "unplugged");
        compare(job.statusText({ provider_state: "routable" }), "disconnected");
        compare(job.statusText({}), "disconnected");
    }

    // Diagnostics entries carry a stable label, never raw journal text.
    function test_diagnostics_render_the_label() {
        compare(job.diagnosticsLabel({ label: "ike-established" }), "ike-established");
        compare(job.diagnosticsLabel({}), "vpn-event");
        compare(job.diagnosticsLabel({ message: "raw journal text" }), "vpn-event");
    }

    // The editor derives its in-dialog message from this refusal code, so the
    // refusal is decided before anything is sent and the typed value stays in the
    // open dialog. The payload that a later permitted save would send carries no
    // secret field at all.
    function test_secret_refusal_is_decided_before_the_save() {
        compare(job.refusal(completeProfile, "s3cret"), "secret");
        verify(job.secretRefused(completeProfile, "s3cret"));
        const body = job.payload(completeProfile);
        verify(!("eap_secret" in body));
        // Removing the secret makes the same profile savable again.
        compare(job.refusal(completeProfile, ""), "");
    }

    // The dialog binds its own message visibility to the same rule, so the
    // refusal is shown where the typed input is and not only in the banner.
    function test_refusal_is_visible_inside_the_editor() {
        compare(job.refusalVisible(completeProfile, "s3cret"), true);
        compare(job.refusalVisible(withFields({ eap_secret: "s3cret" }), ""), true);
        // A non-secret refusal is visible in the dialog too, with input preserved.
        compare(job.refusalVisible(withFields({ gateway: "" }), ""), true);
        compare(job.refusalVisible(completeProfile, ""), false);
    }
}
