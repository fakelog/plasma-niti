![Plasma Niti](https://img.shields.io/badge/plasma--niti-gray?style=for-the-badge&logo=kde&logoColor=white) 
![License](https://img.shields.io/badge/License-GPL--3.0-orange?style=for-the-badge) 
<br>

**A lightweight, drop-in replacement for KDE Plasma 6's plasma-nm, with network, VPN and certificate management powered by systemd-networkd & NetworkManager**

## Table of Contents

- [Overview](#overview)
- [Features](#features)
- [Architecture](#architecture)
- [Documentation](#documentation)
- [Installation](#installation)
- [Reverting to Upstream](#reverting-to-upstream)
- [Development](#development)
- [Acknowledgments](#acknowledgments)

## Overview

`plasma-niti` targets KDE Plasma 6 and keeps the `plasma-nm` applet ID. It supports NetworkManager and a transitional networkd adapter for iwd or wpa_supplicant. M2 compatibility checks use fixtures.

It provides both the native system tray applet and the native System Settings module, matching upstream KDE Plasma 6 Breeze layout, typography, and UX conventions 1:1. It is distributed under the GNU General Public License v3.0 or later, and is a fork of [`plasma-nm-networkd`](https://github.com/lumexren/plasma-nm-networkd) by lumexren, to whom the original design and implementation belong.

## Features

- **True Drop-in Replacement** - Directly replaces `plasma-nm` without breaking existing desktop panel widgets or system package dependencies.
- **Dual Backend Engine** - Automatically detects and operates with `systemd-networkd` or `NetworkManager`.
- **Identical Breeze UI** - Uses native Plasma components and official section headers for a seamless desktop experience.
- **System Settings Integration** - Includes a native C++ KCM module accessible directly from Plasma System Settings under Networking.
- **Live Traffic Monitoring** - Real-time calculation and display of download and upload rates on both the tray applet and settings page.
- **Smart Hardware Discovery** - Automatically detects Wi-Fi adapters and hides wireless interfaces and controls when hardware is unavailable or disabled.
- **Passwordless Actions** - Preconfigured Polkit rules for non-root link state changes, DHCP lease renewal, and DNS cache flushing.

## Architecture

The applet and Network & VPN settings share the `org.niti.qml` module. They subscribe to `org.niti.v1` events and query profiles, VPN links and credential metadata. Physical networking, legacy VPN profiles, diagnostics and the Certificates & Trust settings retain [transitional paths](docs/architecture/CURRENT.md#transition).

The applet and KCM run `/usr/lib/niti/niti-network` as the session user for physical networking. The adapter rechecks ownership before changes and uses the daemon for Ethernet reconfiguration and user Wi-Fi PSK operations. Python remains in use for legacy VPN, settings and [CLI compatibility](docs/api/CURRENT.md). A failed Rust operation is never retried through Python.

Run the [isolated M2 checks](docs/development/TESTING.md#28-plasma-совместимость) with `bash tests/run-m2.sh`.

M1 adds the first standalone Niti layer, implemented and accepted by an independent review with **188 tests passing locally** (a historical local run, not a CI result for the working copy). The committed `test.yml` workflow ran successfully at revision `7e9f548` (run [49148863196](https://github.com/fakelog/plasma-niti/actions/runs/49148863196): `helper` and `workspace` all succeeded; see [Packaging](docs/development/PACKAGING.md)) — that run covers the committed revision, not this working tree, and `makepkg` was not part of it. The layer comprises a Rust workspace (`crates/niti-core` with SQLite state, `crates/niti-daemon`, `crates/niti-system-agent`, `helper` as a library used by the agent), the unprivileged `niti-daemon` serving the versioned D-Bus API `org.niti.v1` on `/org/niti/v1` with versioned events and per-operation polkit, and a separate privileged `niti-system-agent` (`org.niti.SystemAgent1`) that routes only `vpn`/`vpn-read`/`cert-read`/`trust-read`. Profiles CRUD, connect/disconnect, the connection lifecycle, cancel and restart recovery are implemented in the daemon; M3+/secret/policy/diagnostics are declared on the API but return `NotInstalled`. systemd units, D-Bus configs/services and the `org.niti.v1` polkit policy are added. The pre-M1 negative maps in this repository are superseded by the M1 facts in [CURRENT.md](docs/architecture/CURRENT.md); the remaining gaps stay target.

The agreed direction is **Niti Linux Network & Credential Framework**: a desktop-independent, provider-based system framework with Plasma as its first graphical client. Current, transitional and target states are documented separately so planned capabilities are not presented as existing features.

The current codebase gives rise to two projects. **Niti** (`ru.medusa.niti`) manages networking and VPNs. **Sfera** (`ru.medusa.sfera`) manages certificates and trust and now lives in its own project at `/home/fakelog/Проекты/Sfera`; this repository no longer builds, ships or tests it, and Niti only calls Sfera over the documented D-Bus contracts. [Project scope](docs/architecture/TARGET.md#13-целевые-проекты-и-принципы)

See [Current architecture](docs/architecture/CURRENT.md), [Target architecture](docs/architecture/TARGET.md) and [Migration plan](docs/README.md#linear).

## Documentation

The normative documentation index is [docs/README.md](docs/README.md). It covers:

- [Architecture](docs/README.md#разделы), components, provider contracts, data flows and trust boundaries;
- [Реестр архитектурных решений Niti и Sfera в Linear](https://linear.app/medusium/document/reestr-adr-niti-i-sfera-6b2bcbbbda70);
- [Security model, authorization, keys and secrets](docs/security/THREAT_MODEL.md);
- [Milestones, acceptance criteria and migration in Linear](docs/README.md#linear);
- [Current internal and target public APIs](docs/api/README.md);
- [Development, testing and packaging](docs/development/DEVELOPMENT.md).

The active privileged-helper contract remains in [helper/PROTOCOL.md](helper/PROTOCOL.md); it is an internal interface, not a stable public Niti API. Repository-wide guidance for contributors and agents is in [AGENTS.md](AGENTS.md).

## Installation

### Arch Linux (PKGBUILD)

Clone the repository and build using `makepkg`:

```bash
git clone https://github.com/fakelog/plasma-niti.git -b main
cd plasma-niti
makepkg -si
```

> [!NOTE]
> `PKGBUILD` fetches a pinned Git commit, not the working tree. That commit must be available upstream. For a release, use the attached `plasma-niti-vVERSION.tar.gz` or stable AUR package, not the Git tag or automatic Source code archives. See [Packaging](docs/development/PACKAGING.md) for verification.

Apply the changes to your running Plasma session:

```bash
plasmashell --replace &
```

> [!NOTE]
> KDE Plasma caches applet QML in memory. Running `plasmashell --replace &` ensures your active session immediately loads the updated applet without needing a full reboot.

### Local user install

The local overlay requires the packaged `org.niti.qml` module. `./install.sh` installs only user files. Run `./uninstall.sh` before updating; it checks the installation record and refuses to remove modified files. Older overlays without a record require manual review. Neither script changes the system package. `./install-system.sh` builds the Arch package for a system-wide drop-in replacement.

## Reverting to Upstream

To restore the official KDE `plasma-nm` package at any time:

```bash
sudo pacman -S plasma-nm
```

Because `plasma-niti` installs with `conflicts=('plasma-nm')`, pacman asks to remove it as part of that transaction.

## Development

### Upstream sync

This repository is a fork of `upstream` (the original `plasma-nm-networkd`), whose objects are SHA-1 while this repository uses SHA-256. Git therefore refuses to fetch directly between the two, so upstream commits were brought in through a separate mirror clone kept under the gitignored `.upstream/` directory.

Preview the upstream patch with `bash scripts/upstream-sync.sh --dry-run`. Check the initial base and review the patch before applying it to a clean fork. See [Upstream sync](docs/development/DEVELOPMENT.md#14-синхронизация-с-upstream) for the workflow and conflict handling.

### Documentation

The [technical documentation](docs/README.md) distinguishes the current implementation from the target platform. Planning and milestone acceptance live in [Linear](docs/README.md#linear).

## Acknowledgments

- **lumexren** - Author of `plasma-nm-networkd`, the upstream project this fork is based on.
- **KDE Plasma Team** - For the Breeze design system and Kirigami framework.
- **systemd Team** - For `systemd-networkd` and `systemd-resolved`.
- **Community** - For feedback, testing, and contributions.

---

<div align="center">

**Plasma Niti**

This project is licensed under the **GNU General Public License v3.0 or later**. See [LICENSE](./LICENSE) for details.

</div>

