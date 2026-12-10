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

`plasma-niti` is a seamless drop-in replacement for KDE Plasma 6 `plasma-nm`. It allows running KDE Plasma without requiring the heavy `NetworkManager` daemon on systems powered by `systemd-networkd` and `iwd` or `wpa_supplicant`, while retaining full compatibility with `NetworkManager` if present.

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

The Plasma client (Plasmoid and two C++ KCMs) still runs through the single-shot Python `backend.py` and the privileged `niti-helper` invoked through `pkexec`; that path remains the one used by the current UI and is **transitional** (see [TRANSITION.md](docs/architecture/TRANSITION.md)), not the target form.

M1 adds the first standalone Niti layer, implemented and accepted by an independent review with **188 tests passing locally** (GitHub Actions and `makepkg` were not run): a Rust workspace (`crates/niti-core` with SQLite state, `crates/niti-daemon`, `crates/niti-system-agent`, `helper` as a library used by the agent), the unprivileged `niti-daemon` serving the versioned D-Bus API `org.niti.v1` on `/org/niti/v1` with versioned events and per-operation polkit, and a separate privileged `niti-system-agent` (`org.niti.SystemAgent1`) that routes only `vpn`/`vpn-read`/`cert-read`/`trust-read`. Profiles CRUD, connect/disconnect, the connection lifecycle, cancel and restart recovery are implemented in the daemon; M3+/secret/policy/diagnostics are declared on the API but return `NotInstalled`. systemd units, D-Bus configs/services and the `org.niti.v1` polkit policy are added. The pre-M1 negative maps in this repository are superseded by the M1 facts in [CURRENT.md](docs/architecture/CURRENT.md); the remaining gaps stay target.

The agreed direction is **Niti Linux Network & Credential Framework**: a desktop-independent, provider-based system framework with Plasma as its first graphical client. Current, transitional and target states are documented separately so planned capabilities are not presented as existing features.

See [Current architecture](docs/architecture/CURRENT.md), [Target architecture](docs/architecture/TARGET.md) and [Migration plan](docs/roadmap/MIGRATION.md).

## Documentation

The normative documentation index is [docs/README.md](docs/README.md). It covers:

- [Architecture](docs/architecture/OVERVIEW.md), components, provider contracts, data flows and trust boundaries;
- [Architecture Decision Records](docs/adr/README.md);
- [Security model, authorization, keys and secrets](docs/security/THREAT_MODEL.md);
- [Milestones, acceptance criteria and migration](docs/roadmap/MILESTONES.md);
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
> The current `PKGBUILD` fetches the remote `main` branch. Uncommitted or unpushed local changes are not included in this package build; see [Development](docs/development/DEVELOPMENT.md) for local workflows.

Apply the changes to your running Plasma session:

```bash
plasmashell --replace &
```

> [!NOTE]
> KDE Plasma caches applet QML in memory. Running `plasmashell --replace &` ensures your active session immediately loads the updated applet without needing a full reboot.

### Local user install

`./install.sh` installs the applet into `~/.local/share/plasma/plasmoids/` and, when passwordless sudo is available, the KCM plugin system-wide. `./install-system.sh` builds the Arch package for a system-wide drop-in replacement.

## Reverting to Upstream

To restore the official KDE `plasma-nm` package at any time:

```bash
sudo pacman -S plasma-nm
```

Because `plasma-niti` installs with `conflicts=('plasma-nm')`, pacman asks to remove it as part of that transaction.

## Development

### Upstream sync

This repository is a fork of `upstream` (the original `plasma-nm-networkd`), whose objects are SHA-1 while this repository uses SHA-256. Git therefore refuses to fetch directly between the two, so upstream commits were brought in through a separate mirror clone kept under the gitignored `.upstream/` directory.

The `scripts/upstream-sync.sh` helper is not present in the current tree, so the former automated sync commands are not available. Restoring upstream synchronization is an open development task; the remaining local mirror conventions are recorded in [Development](docs/development/DEVELOPMENT.md).

### Documentation

The [normative documentation](docs/README.md) is part of this repository. It records the current implementation separately from the target Niti platform and tracks migration and acceptance in the roadmap.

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

