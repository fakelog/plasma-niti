![Plasma Niti](https://img.shields.io/badge/plasma--niti-gray?style=for-the-badge&logo=kde&logoColor=white) 
![License](https://img.shields.io/badge/License-GPL--3.0-orange?style=for-the-badge) 
<br>

**A lightweight, drop-in replacement for KDE Plasma 6's plasma-nm, with network, VPN and certificate management powered by systemd-networkd & NetworkManager**

## Table of Contents

- [Overview](#overview)
- [Features](#features)
- [Architecture](#architecture)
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

| Component | Path / Identifier | Description |
|:----------|:------------------|:------------|
| **Tray Applet** | `org.kde.plasma.networkmanagement` | Native Plasma 6 plasmoid providing compact and full representations |
| **System Settings KCM** | `kcm_networkmanagement.so` | C++ Qt6/KF6 KCM module using dual-pane `Kirigami.Page` & `FormLayout` |
| **Backend Engine** | `backend.py` | Asynchronous Python daemon interfacing with `networkctl`, `resolvectl`, `nmcli`, `iwctl`, `wpa_cli` |
| **Polkit Rules** | `10-plasma-niti.rules` | Passwordless execution for network actions without sudo prompts |

## Installation

### Arch Linux (PKGBUILD)

Clone the repository and build using `makepkg`:

```bash
git clone https://github.com/fakelog/plasma-niti.git -b main
cd plasma-niti
makepkg -si
```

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

This repository is a fork of `upstream` (the original `plasma-nm-networkd`), whose objects are SHA-1 while this repository uses SHA-256. Git therefore refuses to fetch directly between the two, so upstream commits are brought in through a separate mirror clone kept under the gitignored `.upstream/` directory.

```bash
./scripts/upstream-sync.sh            # fetch, generate patches, apply them with git am --3way
./scripts/upstream-sync.sh --dry-run  # only fetch and regenerate .upstream/patches
./scripts/upstream-sync.sh --set <sha1>  # record the upstream commit to sync from next time
```

- The mirror lives in `.upstream/mirror` and the generated patches in `.upstream/patches`.
- The last processed upstream commit is stored in `.upstream/SYNCED_UPSTREAM`. On a fresh clone it is seeded from the `v6.8.3` tag, the release this fork started from.
- The script never pushes and never creates commits of its own; commits come only from `git am` applying upstream patches. If a patch does not apply, it stops with the `git am` state intact: upstream blobs are SHA-1, so `--3way` cannot synthesize the pre-image and you apply the failing patch by hand (`patch -p1 < .upstream/patches/0001-*.patch`, then `git add -A && git am --continue`), or discard the sync with `git am --abort`.

### Documentation

`ARCHITECTURE.md`, `ROADMAP.md` and `STATUS.md` are maintained separately by the project owner and are not part of this upstream-derived tree.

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

