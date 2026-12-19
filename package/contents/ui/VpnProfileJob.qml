import QtQml

QtObject {
    function secretRefused(profile, secret) {
        return Boolean(secret) || Object.keys(profile).some(k => /^(eap_secret|password|key_pem|content_b64)$/i.test(k))
    }

    function refusal(profile, secret) {
        if (secretRefused(profile, secret)) return "secret"
        for (const key of ["name", "gateway", "server_id", "ca_id", "cert_id"]) {
            if (!String(profile[key] || "").trim()) return key
        }
        if (profile.mode === "split" && !profile.remote_ts?.length) return "remote_ts"
        return ""
    }

    function refusalVisible(profile, secret) { return refusal(profile, secret) !== "" }

    function profileIdFor(name) {
        return String(name).toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "").slice(0, 64) || "vpn"
    }

    function payload(profile) {
        const result = {profile_id: profile.id || profileIdFor(profile.name)}
        for (const key of ["name", "enabled", "gateway", "server_id", "auth", "local_id",
                           "cert_id", "ca_id", "eap_id", "proposals_ike", "proposals_esp",
                           "mode", "remote_ts", "dns", "dpd_delay", "always_on"]) {
            if (key in profile) result[key] = profile[key]
        }
        return result
    }

    function vpnSas(states) {
        return Object.keys(states || {}).map(id => ({
            id, state: states[id] === "Connected" ? "ESTABLISHED" : states[id]
        }))
    }

    function establishedNames(sas) {
        return sas.filter(sa => sa.state === "ESTABLISHED").map(sa => sa.id)
    }

    function canAct(actions, id, verb) {
        return actions?.[id]?.includes?.(verb) === true
    }

    function editorSaveState(editor, actions) {
        const incomplete = editor.missingName || editor.missingGateway || editor.missingServerId
            || editor.missingCa || editor.missingCert || editor.missingSubnets
        const canSave = !editor.profileMissing && !incomplete && canAct(actions, editor.profileIdentity.id, "save")
        return {canSave, showRequirements: !editor.profileMissing && incomplete}
    }

    function stateKnown(profile, managedStatesKnown) {
        return Boolean(profile?.id && (managedStatesKnown || profile.legacy === true))
    }

    function stateFor(sas, profile, managedStatesKnown) {
        if (!stateKnown(profile, managedStatesKnown)) return null
        const id = profile.id
        let first = null
        for (const sa of sas) {
            if (!sa || (sa.id !== id && sa.ike !== "niti-" + id)) continue
            if (sa.state === "ESTABLISHED") return sa
            if (!first) first = sa
        }
        return first
    }

    function stateText(sas, profile, managedStatesKnown, connected, disconnected, unknown) {
        if (!stateKnown(profile, managedStatesKnown)) return unknown
        const sa = stateFor(sas, profile, managedStatesKnown)
        if (sa?.state === "ESTABLISHED") return connected
        if (!sa?.state || sa.state === "Disconnected") return disconnected
        return sa.state
    }

    function establishedCount(profiles, sas, managedStatesKnown) {
        return profiles.filter(profile => stateFor(sas, profile, managedStatesKnown)?.state === "ESTABLISHED").length
    }

    function findProfile(profiles, id) {
        return id ? profiles.find(profile => profile && profile.id === id) || null : null
    }

    function editorIdentity(profile) {
        return {id: profile?.id || "", enabled: profile?.enabled !== false, eap_id: profile?.eap_id || ""}
    }

    function networkLinks(links) { return links || [] }
    function linkIsConnected(link) { return Boolean(link && link.state === "Connected") }
    function statusText(link) { return link.provider_state === "no-carrier" ? "unplugged" : "disconnected" }
    function diagnosticsLabel(entry) { return entry.label || "vpn-event" }
}
