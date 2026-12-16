# Maintainer: fakelog <fakelog@users.noreply.github.com>

pkgname=plasma-niti
pkgver=0.1.0
pkgrel=1
pkgdesc="Plasma applet and System Settings module for network, VPN and certificate management, powered by systemd-networkd & NetworkManager, drop-in replacement for plasma-nm"
arch=('x86_64' 'aarch64')
url="https://github.com/fakelog/plasma-niti"
license=('GPL-3.0-or-later')
depends=(
    'libplasma'
    'kcmutils'
    'kirigami'
    'kirigami-addons'
    'qt6-declarative'
    'kdeclarative'
    'python'
    'python-dbus'
    'python-gobject'
    'p11-kit'
    'bubblewrap'
    'ca-certificates-utils'
    'openssl'
    'polkit'
    'dbus'
    'glib2'
    'libsecret'
    'sqlite'
)
makedepends=(
    'git'
    'cargo'
    'gcc'
    'qt6-base'
    'qt6-declarative'
    'kcmutils'
    'kcoreaddons'
    'ki18n'
    'gettext'
    'glib2-devel'
)
optdepends=(
    'strongswan: IKEv2/IPsec VPN profiles via swanctl'
    'networkmanager: For NetworkManager backend support'
    'systemd: For systemd-networkd and the Sfera machine certificate service'
    'iwd: Intel wireless daemon for Wi-Fi'
    'wpa_supplicant: Alternative Wi-Fi management'
)
provides=('plasma-nm' 'plasma-nm-networkd')
conflicts=('plasma-nm')
replaces=('plasma-nm-networkd')
install="${pkgname}.install"
_commit=cb546ac63995d68a78615be33b62455c2103d191772d7e73d6e040ca26b9fbf7
source=("git+${url}.git#commit=${_commit}")
sha256sums=('SKIP')

_build_niti() {
    cargo build --release --locked --workspace --features trust-arch,niti-secrets/secret-service --target-dir "${srcdir}/target"
}

binaries=(niti-helper niti-daemon niti-system-agent niti-trust-store niti-trust-session niti-user-session niti-machine-secret)

_package_niti() {
    install -Dm644 systemd/org.niti.TrustLauncher1.desktop "${pkgdir}/etc/xdg/autostart/org.niti.TrustLauncher1.desktop"
    install -Dm644 systemd/org.niti.UserSecret1.desktop "${pkgdir}/etc/xdg/autostart/org.niti.UserSecret1.desktop"
    install -Dm644 dbus/org.niti.TrustLauncher1.conf "${pkgdir}/usr/share/dbus-1/system.d/org.niti.TrustLauncher1.conf"
    install -Dm644 dbus/org.niti.UserSecret1.conf "${pkgdir}/usr/share/dbus-1/system.d/org.niti.UserSecret1.conf"
    install -Dm644 systemd/niti-trust-tmpfiles.conf "${pkgdir}/usr/lib/tmpfiles.d/niti-trust.conf"
    local binary
    for binary in "${binaries[@]}"; do
        install -Dm755 "${srcdir}/target/release/${binary}" "${pkgdir}/usr/lib/niti/${binary}"
    done
}

prepare() {
    cd "${pkgname}" || return 1
    local state
    state=$(git status --porcelain --untracked-files=all --ignored) || return 1
    if [[ $(git rev-parse --verify HEAD) != "$_commit" || -n $state ]]; then
        echo "Expected a clean source checkout at $_commit" >&2
        return 1
    fi
}

build() {
    cd "${pkgname}"

    # Compile translations
    mkdir -p package/contents/locale/tr/LC_MESSAGES
    msgfmt po/tr.po -o package/contents/locale/tr/LC_MESSAGES/plasma_applet_org.kde.plasma.networkmanagement.mo
    cp package/contents/locale/tr/LC_MESSAGES/plasma_applet_org.kde.plasma.networkmanagement.mo \
       package/contents/locale/tr/LC_MESSAGES/plasma_applet_org.kde.plasma.networkd.mo

    # Build the privileged helper, the unprivileged daemon, the system agent and
    # the read-only trust store executor
    _build_niti

    # Build KCMs
    (cd kcm && ./build-kcm.sh)
    make -C sfera OUT="${srcdir}/sfera-build"

    # Built outside package/ so the module is not shipped inside the plasmoid
    (cd package/plugin && BUILD_DIR="${srcdir}/org.niti.qml" ./build-plugin.sh)
}

package() {
    cd "${pkgname}"

    local qml_module_dir="${srcdir}/org.niti.qml/qml/org/niti/qml"

    # 1. Install Plasmoid
    local plasmoid_dir="${pkgdir}/usr/share/plasma/plasmoids/org.kde.plasma.networkmanagement"
    install -dm755 "${plasmoid_dir}"
    cp -r package/* "${plasmoid_dir}/"
    rm -rf "${plasmoid_dir}/plugin"
    find "${plasmoid_dir}" -name '__pycache__' -type d -prune -exec rm -rf {} +
    chmod +x "${plasmoid_dir}/contents/scripts/backend.py"

    # 2. Install the org.niti.qml module (org.niti.v1 D-Bus client for QML)
    install -Dm755 "${qml_module_dir}/libnitiqmlplugin.so" \
        "${pkgdir}/usr/lib/qt6/qml/org/niti/qml/libnitiqmlplugin.so"
    install -Dm644 "${qml_module_dir}/qmldir" "${pkgdir}/usr/lib/qt6/qml/org/niti/qml/qmldir"
    if [ -f "${qml_module_dir}/plugins.qmltypes" ]; then
        install -Dm644 "${qml_module_dir}/plugins.qmltypes" \
            "${pkgdir}/usr/lib/qt6/qml/org/niti/qml/plugins.qmltypes"
    fi

    # 3. Install KCM plugins and desktop entries for System Settings
    install -Dm755 kcm/kcm_networkmanagement.so "${pkgdir}/usr/lib/qt6/plugins/plasma/kcms/systemsettings/kcm_networkmanagement.so"
    install -Dm644 kcm/kcm_networkmanagement.desktop "${pkgdir}/usr/share/applications/kcm_networkmanagement.desktop"
    make -C sfera OUT="${srcdir}/sfera-build" DESTDIR="${pkgdir}" install

    # 4. Install the privileged helper, the unprivileged daemon, the system agent
    #    and the read-only trust store executor
    _package_niti

    # 5. Install translations to system locale
    local locale_dir="${pkgdir}/usr/share/locale/tr/LC_MESSAGES"
    install -dm755 "${locale_dir}"
    if [ -f "package/contents/locale/tr/LC_MESSAGES/plasma_applet_org.kde.plasma.networkmanagement.mo" ]; then
        install -Dm644 "package/contents/locale/tr/LC_MESSAGES/plasma_applet_org.kde.plasma.networkmanagement.mo" \
            "${locale_dir}/plasma_applet_org.kde.plasma.networkmanagement.mo"
    fi

    # 6. Install polkit policy and the passwordless read rule
    install -Dm644 polkit/org.kde.niti.helper.policy "${pkgdir}/usr/share/polkit-1/actions/org.kde.niti.helper.policy"
    install -Dm644 polkit/org.niti.v1.policy "${pkgdir}/usr/share/polkit-1/actions/org.niti.v1.policy"
    install -Dm644 10-plasma-niti.rules "${pkgdir}/usr/share/polkit-1/rules.d/10-plasma-niti.rules"

    # 7. Install the daemon/agent/trust-store units, the service users and D-Bus policy
    install -Dm644 systemd/niti.conf "${pkgdir}/usr/lib/sysusers.d/niti.conf"
    install -Dm644 systemd/niti-secret.conf "${pkgdir}/usr/lib/sysusers.d/niti-secret.conf"
    install -Dm644 systemd/niti-daemon.service "${pkgdir}/usr/lib/systemd/system/niti-daemon.service"
    install -Dm644 systemd/niti-system-agent.service "${pkgdir}/usr/lib/systemd/system/niti-system-agent.service"
    install -Dm644 systemd/niti-trust-store.service "${pkgdir}/usr/lib/systemd/system/niti-trust-store.service"
    install -Dm644 systemd/niti-secret.service "${pkgdir}/usr/lib/systemd/system/niti-secret.service"
    install -Dm644 dbus/org.niti.v1.conf "${pkgdir}/usr/share/dbus-1/system.d/org.niti.v1.conf"
    install -Dm644 dbus/org.niti.SystemAgent.conf "${pkgdir}/usr/share/dbus-1/system.d/org.niti.SystemAgent.conf"
    install -Dm644 dbus/org.niti.TrustStore1.conf "${pkgdir}/usr/share/dbus-1/system.d/org.niti.TrustStore1.conf"
    install -Dm644 dbus/org.niti.MachineSecret1.conf "${pkgdir}/usr/share/dbus-1/system.d/org.niti.MachineSecret1.conf"
    install -Dm644 dbus/org.niti.v1.service "${pkgdir}/usr/share/dbus-1/system-services/org.niti.v1.service"
    install -Dm644 dbus/org.niti.SystemAgent.service "${pkgdir}/usr/share/dbus-1/system-services/org.niti.SystemAgent.service"
    install -Dm644 dbus/org.niti.TrustStore1.service "${pkgdir}/usr/share/dbus-1/system-services/org.niti.TrustStore1.service"
    install -Dm644 dbus/org.niti.MachineSecret1.service "${pkgdir}/usr/share/dbus-1/system-services/org.niti.MachineSecret1.service"

    # 8. Install license
    install -Dm644 LICENSE "${pkgdir}/usr/share/licenses/${pkgname}/LICENSE"
}
