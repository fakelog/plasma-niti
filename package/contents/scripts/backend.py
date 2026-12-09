#!/usr/bin/env python3
"""
Universal Plasma Niti backend helper
Supports both systemd-networkd and NetworkManager as drop-in backends.
Auto-detects running network manager daemon and provides unified JSON API.
"""

import sys
import json
import subprocess
import shutil
import os
import re
import time
import base64
import tempfile

from niti import paths, secrets as niti_secrets


def run_cmd(cmd_list, timeout=10, input_data=None):
    try:
        res = subprocess.run(
            cmd_list, capture_output=True, text=True, timeout=timeout,
            input=input_data,
        )
        return res.returncode, res.stdout.strip(), res.stderr.strip()
    except Exception as e:
        return -1, "", str(e)

def get_link_traffic(name):
    rx = 0
    tx = 0
    try:
        rx_path = f"/sys/class/net/{name}/statistics/rx_bytes"
        tx_path = f"/sys/class/net/{name}/statistics/tx_bytes"
        if os.path.exists(rx_path):
            with open(rx_path, "r") as f:
                rx = int(f.read().strip())
        if os.path.exists(tx_path):
            with open(tx_path, "r") as f:
                tx = int(f.read().strip())
    except Exception:
        pass
    return rx, tx

def strip_ansi(text):
    return re.sub(r'\x1b\[[0-9;]*[A-Za-z]', '', text)

def split_nmcli_terse(line):
    fields = []
    buf = []
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if ch == "\\" and i + 1 < n:
            nxt = line[i + 1]
            if nxt in (":", "\\"):
                buf.append(nxt)
                i += 2
                continue
        if ch == ":":
            fields.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
        i += 1
    fields.append("".join(buf))
    return fields

def rssi_to_signal(rssi_dbm):
    return max(0, min(100, 2 * (int(round(float(rssi_dbm))) + 100)))

def unescape_hex_ssid(raw):
    if not raw or "\\" not in raw:
        return raw
    out = bytearray()
    i = 0
    n = len(raw)
    while i < n:
        if raw[i] == "\\" and i + 1 < n:
            if raw[i + 1] == "\\":
                out.append(ord("\\"))
                i += 2
                continue
            if raw[i + 1] == "x" and i + 4 <= n:
                hex_part = raw[i + 2:i + 4]
                if all(c in "0123456789abcdefABCDEF" for c in hex_part):
                    out.append(int(hex_part, 16))
                    i += 4
                    continue
        out.extend(raw[i].encode("utf-8"))
        i += 1
    return out.decode("utf-8", errors="replace")

def is_wifi_rfkill_blocked(iface=None):
    if iface:
        phy_dir = f"/sys/class/net/{iface}/phy80211"
        try:
            if os.path.isdir(phy_dir):
                rfkill_dirs = [d for d in os.listdir(phy_dir) if d.startswith("rfkill")]
                if rfkill_dirs:
                    for d in rfkill_dirs:
                        for state_file in ("soft", "hard"):
                            path = os.path.join(phy_dir, d, state_file)
                            if os.path.exists(path):
                                with open(path, "r") as f:
                                    if f.read().strip() == "1":
                                        return True
                    return False
        except Exception:
            pass

    code_rf, out_rf, _ = run_cmd(["rfkill", "list", "wifi"])
    if code_rf != 0 or not out_rf:
        return False

    blocks = []
    current = []
    for line in out_rf.splitlines():
        if re.match(r'^\d+:', line):
            if current:
                blocks.append("\n".join(current))
            current = [line]
        elif current:
            current.append(line)
    if current:
        blocks.append("\n".join(current))

    if not blocks:
        return False
    return all(("Soft blocked: yes" in b or "Hard blocked: yes" in b) for b in blocks)

def get_iw_wifi_info(iface):
    ssid = None
    signal = None

    if shutil.which("iw"):
        code_link, out_link, _ = run_cmd(["iw", "dev", iface, "link"])
        if code_link == 0 and out_link:
            for line in out_link.splitlines():
                m_ssid = re.match(r'^\s*SSID:\s*(.+?)\s*$', line)
                if m_ssid and ssid is None:
                    cand = unescape_hex_ssid(m_ssid.group(1))
                    if cand:
                        ssid = cand
                m_sig = re.search(r'signal:\s*(-?\d+(?:\.\d+)?)\s*dBm', line)
                if m_sig and signal is None:
                    try:
                        signal = rssi_to_signal(m_sig.group(1))
                    except Exception:
                        pass

        if ssid is None:
            code_info, out_info, _ = run_cmd(["iw", "dev", iface, "info"])
            if code_info == 0 and out_info:
                for line in out_info.splitlines():
                    m_ap = re.match(r'^\s+ssid\s+(.+)$', line)
                    if m_ap:
                        cand = unescape_hex_ssid(m_ap.group(1).strip())
                        if cand:
                            ssid = cand
                            break

    if ssid is None and shutil.which("iwgetid"):
        code_ig, out_ig, _ = run_cmd(["iwgetid", "-r", iface])
        if code_ig == 0 and out_ig.strip():
            ssid = out_ig.strip()

    return ssid, signal

def detect_backend():
    # 1. Check NetworkManager
    code_nm, out_nm, _ = run_cmd(["systemctl", "is-active", "NetworkManager"])
    if code_nm == 0 and out_nm.strip() == "active":
        return "NetworkManager"

    # 2. Check systemd-networkd
    code_netd, out_netd, _ = run_cmd(["systemctl", "is-active", "systemd-networkd"])
    if code_netd == 0 and out_netd.strip() == "active":
        return "systemd-networkd"

    # 3. Fallback checks via CLI tools
    if shutil.which("nmcli"):
        code_nmcli, _, _ = run_cmd(["nmcli", "general", "status"])
        if code_nmcli == 0:
            return "NetworkManager"

    return "systemd-networkd"

# ==========================================
# NetworkManager Driver
# ==========================================

def nm_get_status():
    code_gen, out_gen, _ = run_cmd(["nmcli", "-t", "-f", "STATE,CONNECTIVITY,WIFI", "general"])
    is_online = False
    wifi_hw_enabled = True

    if code_gen == 0 and out_gen:
        parts = split_nmcli_terse(out_gen.splitlines()[0])
        state = parts[0].strip() if len(parts) > 0 else ""
        wifi_state = parts[2].strip() if len(parts) > 2 else "enabled"
        is_online = (state in ("connected", "connected (global)", "connected (site only)"))
        wifi_hw_enabled = (wifi_state.lower() == "enabled")

    code_dev, out_dev, _ = run_cmd(["nmcli", "-t", "-f", "DEVICE,TYPE,STATE,CONNECTION", "device"])
    links = []
    active_link = None
    wifi_ifaces = []
    has_wifi_hardware = False
    connected_wifi_map = {}

    if code_dev == 0 and out_dev:
        for line in out_dev.splitlines():
            parts = split_nmcli_terse(line)
            if len(parts) < 3:
                continue
            dev, dev_type, dev_state = parts[0].strip(), parts[1].strip(), parts[2].strip()
            conn_name = parts[3].strip() if len(parts) > 3 else ""
            if conn_name == "--":
                conn_name = ""

            if not dev or dev == "lo":
                continue

            link_type = "ether"
            if dev_type in ("wifi", "wlan"):
                link_type = "wlan"
                has_wifi_hardware = True
                if dev not in wifi_ifaces:
                    wifi_ifaces.append(dev)
            elif dev_type in ("wireguard", "vpn"):
                link_type = "wireguard"
            elif dev_type in ("bridge", "bridge-slave", "tun", "tap"):
                link_type = "bridge"

            is_connected = (dev_state == "connected" or dev_state.startswith("connected "))
            if is_connected and not active_link:
                active_link = dev

            ipv4_list = []
            ipv6_list = []
            gateway = ""
            dns_list = []
            mac = ""
            mtu = 1500

            code_show, out_show, _ = run_cmd(["nmcli", "-t", "-f", "IP4,IP6,GENERAL", "device", "show", dev])
            if code_show == 0 and out_show:
                for s_line in out_show.splitlines():
                    if s_line.startswith("IP4.ADDRESS"):
                        ip_val = s_line.partition(":")[2].strip()
                        if ip_val: ipv4_list.append(ip_val)
                    elif s_line.startswith("IP4.GATEWAY"):
                        gateway = s_line.partition(":")[2].strip()
                    elif s_line.startswith("IP4.DNS"):
                        dns_val = s_line.partition(":")[2].strip()
                        if dns_val: dns_list.append(dns_val)
                    elif s_line.startswith("IP6.ADDRESS"):
                        ip6_val = s_line.partition(":")[2].strip()
                        if ip6_val and not ip6_val.startswith("fe80"): ipv6_list.append(ip6_val)
                    elif s_line.startswith("GENERAL.HWADDR"):
                        mac = s_line.partition(":")[2].strip()
                    elif s_line.startswith("GENERAL.MTU"):
                        try: mtu = int(s_line.partition(":")[2].strip())
                        except: pass

            dev_ssid = None
            dev_sig = None
            dev_sec = ""
            if link_type == "wlan" and is_connected:
                code_wconn, out_wconn, _ = run_cmd([
                    "nmcli", "-t", "-f", "SSID,SIGNAL,SECURITY,IN-USE",
                    "device", "wifi", "list", "ifname", dev, "--rescan", "no"
                ])
                if code_wconn == 0 and out_wconn:
                    for w_line in out_wconn.splitlines():
                        w_parts = split_nmcli_terse(w_line)
                        if len(w_parts) >= 4 and w_parts[3].strip() == "*":
                            cand_ssid = w_parts[0].strip()
                            if cand_ssid and cand_ssid != "--":
                                dev_ssid = cand_ssid
                            try:
                                dev_sig = int(w_parts[1].strip())
                            except Exception:
                                pass
                            sec_raw = w_parts[2].strip()
                            if sec_raw and sec_raw != "--":
                                dev_sec = sec_raw
                            break

                if not dev_ssid or dev_sig is None:
                    iw_ssid, iw_sig = get_iw_wifi_info(dev)
                    if not dev_ssid and iw_ssid:
                        dev_ssid = iw_ssid
                    if dev_sig is None and iw_sig is not None:
                        dev_sig = iw_sig

                if not dev_ssid and conn_name:
                    code_con, out_con, _ = run_cmd([
                        "nmcli", "-t", "-g", "802-11-wireless.ssid",
                        "connection", "show", "id", conn_name
                    ])
                    if code_con == 0 and out_con.strip():
                        dev_ssid = out_con.splitlines()[0].strip()
                    if not dev_ssid:
                        dev_ssid = conn_name

                if dev_ssid and dev_sig is None:
                    dev_sig = 75
                elif dev_sig is None:
                    dev_sig = 0

                if dev_ssid:
                    connected_wifi_map[dev] = {
                        "interface": dev,
                        "ssid": dev_ssid,
                        "signal": dev_sig,
                        "security": dev_sec.lower() if dev_sec else ""
                    }

            rx_b, tx_b = get_link_traffic(dev)

            link_entry = {
                "name": dev,
                "type": link_type,
                "up": is_connected or dev_state in ("connecting", "using") or dev_state.startswith("connecting"),
                "carrier": is_connected,
                "state": "routable" if is_connected else ("down" if dev_state in ("disconnected", "unavailable") else dev_state),
                "connection_name": conn_name,
                "mac": mac,
                "mtu": mtu,
                "rx_bytes": rx_b,
                "tx_bytes": tx_b,
                "ipv4": ipv4_list,
                "ipv6": ipv6_list,
                "gateway": gateway,
                "dns": dns_list
            }
            if link_type == "wlan":
                link_entry["ssid"] = dev_ssid or ""
                link_entry["signal"] = dev_sig if is_connected else 0
                link_entry["security"] = dev_sec.lower() if dev_sec else ""
            links.append(link_entry)

    wifi_usable = (
        has_wifi_hardware
        and wifi_hw_enabled
        and (any(not is_wifi_rfkill_blocked(i) for i in wifi_ifaces) if wifi_ifaces else False)
    )

    primary_wlan = None
    if active_link and active_link in wifi_ifaces:
        primary_wlan = active_link
    elif connected_wifi_map:
        primary_wlan = next((i for i in wifi_ifaces if i in connected_wifi_map), None)
    if not primary_wlan and wifi_ifaces:
        primary_wlan = next((i for i in wifi_ifaces if not is_wifi_rfkill_blocked(i)), wifi_ifaces[0])

    connected_wifi_obj = None
    if primary_wlan and primary_wlan in connected_wifi_map:
        c = connected_wifi_map[primary_wlan]
        connected_wifi_obj = {
            "interface": primary_wlan,
            "ssid": c["ssid"],
            "signal": c["signal"]
        }
    elif connected_wifi_map:
        conn_iface = next(iter(connected_wifi_map))
        c = connected_wifi_map[conn_iface]
        connected_wifi_obj = {
            "interface": conn_iface,
            "ssid": c["ssid"],
            "signal": c["signal"]
        }

    return {
        "backend": "NetworkManager",
        "online": is_online,
        "active_link": active_link,
        "systemd_networkd": { "active": False, "operational_state": "NetworkManager" },
        "links": links,
        "wifi": {
            "available": wifi_usable,
            "interfaces": wifi_ifaces,
            "primary_interface": primary_wlan,
            "backend": "NetworkManager",
            "connected": connected_wifi_obj
        }
    }

def nm_wifi_scan(iface=None):
    cmd = ["nmcli", "-t", "-f", "SSID,SIGNAL,SECURITY,IN-USE", "device", "wifi", "list"]
    if iface:
        cmd.extend(["ifname", iface])
    cmd.extend(["--rescan", "auto"])
    code_scan, out_scan, _ = run_cmd(cmd)
    if code_scan != 0:
        return {"success": False, "error": "Failed to scan wifi via nmcli", "networks": []}

    networks = []
    seen = set()

    for line in out_scan.splitlines():
        parts = split_nmcli_terse(line)
        if len(parts) >= 4:
            ssid = parts[0].strip()
            if not ssid or ssid in seen:
                continue
            seen.add(ssid)
            
            sig_val = 50
            try: sig_val = int(parts[1].strip())
            except: pass

            sec = parts[2].strip() or "open"
            is_in_use = (parts[3].strip() == "*")

            networks.append({
                "ssid": ssid,
                "security": sec.lower(),
                "signal": sig_val,
                "connected": is_in_use
            })

    networks.sort(key=lambda x: (not x["connected"], -x["signal"]))
    return {"success": True, "networks": networks}

def nm_wifi_connect(ssid, passphrase=None):
    if passphrase:
        return _nm_wifi_connect_with_secret(ssid, passphrase)
    code, out, err = run_cmd(["nmcli", "device", "wifi", "connect", ssid], timeout=20)
    return {
        "success": (code == 0),
        "message": out if code == 0 else err,
        "error": err if code != 0 else None
    }

def _nm_wifi_connect_with_secret(ssid, passphrase):
    """`nmcli device wifi connect` has no passwd-file in 1.58, but
    `nmcli connection up ... passwd-file` does, so the PSK stays out of argv."""
    conn_name = f"niti-{ssid}"
    code_exists, out_exists, _ = run_cmd(["nmcli", "-g", "NAME", "connection", "show", conn_name])
    created = not (code_exists == 0 and out_exists.strip())

    if created:
        code_add, out_add, err_add = run_cmd([
            "nmcli", "connection", "add", "type", "wifi",
            "con-name", conn_name, "ssid", ssid,
            "wifi-sec.key-mgmt", "wpa-psk",
        ])
        if code_add != 0:
            message = redact(err_add or out_add, passphrase)
            return {"success": False, "message": message, "error": message}

    path = None
    try:
        path = write_secret_file(f"802-11-wireless-security.psk:{passphrase}\n")
        code, out, err = run_cmd([
            "nmcli", "connection", "up", "id", conn_name, "passwd-file", path,
        ], timeout=20)
    finally:
        if path:
            try:
                os.unlink(path)
            except OSError:
                pass

    if code == 0:
        return {"success": True, "message": out}
    if created:
        run_cmd(["nmcli", "connection", "delete", conn_name])
    message = redact(err or out, passphrase)
    return {"success": False, "message": message, "error": message}

def nm_wifi_disconnect(iface=None):
    wlan = iface
    if not wlan:
        status = nm_get_status()
        wlan = status.get("wifi", {}).get("primary_interface")
    if wlan:
        code, out, err = run_cmd(["nmcli", "device", "disconnect", wlan])
        return {"success": (code == 0), "message": out if code == 0 else err}
    return {"success": False, "error": "No wireless device to disconnect"}

def nm_link_action(action, link_name):
    if action in ("connect", "up"):
        code, out, err = run_cmd(["nmcli", "device", "connect", link_name])
        return {"success": (code == 0), "action": action, "link": link_name, "message": out if code == 0 else err}
    elif action in ("disconnect", "down"):
        code, out, err = run_cmd(["nmcli", "device", "disconnect", link_name])
        return {"success": (code == 0), "action": action, "link": link_name, "message": out if code == 0 else err}
    elif action in ("reconfigure", "renew"):
        code, out, err = run_cmd(["nmcli", "device", "reapply", link_name])
        return {"success": (code == 0), "action": action, "link": link_name, "output": out if code == 0 else err}
    return {"success": False, "error": f"Unknown action {action}"}

# ==========================================
# systemd-networkd Driver
# ==========================================

def get_netd_wifi_iface_info(iface, nc_info=None, is_up=True):
    blocked = is_wifi_rfkill_blocked(iface)
    usable = False
    backend_w = "none"
    ssid = None
    signal = None
    security = ""

    if not blocked:
        if shutil.which("iwctl"):
            code_iwd, out_iwd, _ = run_cmd(["iwctl", "station", iface, "show"])
            if code_iwd == 0:
                backend_w = "iwd"
                usable = True
                avg_signal = None
                inst_signal = None
                for raw_line in out_iwd.splitlines():
                    line = strip_ansi(raw_line).strip()
                    if not line:
                        continue
                    m_ssid = re.match(r'^Connected network\s+(.+)$', line)
                    if m_ssid:
                        cand = m_ssid.group(1).strip()
                        if cand:
                            ssid = cand
                        continue
                    m_avg = re.match(r'^AverageRSSI\s+(-?\d+(?:\.\d+)?)\s*dBm$', line)
                    if m_avg:
                        try:
                            avg_signal = rssi_to_signal(m_avg.group(1))
                        except Exception:
                            pass
                        continue
                    m_rssi = re.match(r'^RSSI\s+(-?\d+(?:\.\d+)?)\s*dBm$', line)
                    if m_rssi:
                        try:
                            inst_signal = rssi_to_signal(m_rssi.group(1))
                        except Exception:
                            pass
                        continue
                    m_sec = re.match(r'^Security\s+(.+)$', line)
                    if m_sec:
                        security = m_sec.group(1).strip()
                signal = avg_signal if avg_signal is not None else inst_signal

        if not usable and shutil.which("wpa_cli"):
            code_wpa, out_wpa, _ = run_cmd(["wpa_cli", "-i", iface, "ping"])
            if code_wpa == 0 and "PONG" in out_wpa:
                backend_w = "wpa_supplicant"
                usable = True
                code_st, out_st, _ = run_cmd(["wpa_cli", "-i", iface, "status"])
                if code_st == 0 and out_st:
                    wpa_state = ""
                    raw_ssid = ""
                    key_mgmt = ""
                    for line in out_st.splitlines():
                        if line.startswith("wpa_state="):
                            wpa_state = line.split("=", 1)[1].strip()
                        elif line.startswith("ssid="):
                            raw_ssid = line.split("=", 1)[1].strip()
                        elif line.startswith("key_mgmt="):
                            key_mgmt = line.split("=", 1)[1].strip()
                    if raw_ssid and wpa_state not in ("DISCONNECTED", "INACTIVE", "INTERFACE_DISABLED", "SCANNING"):
                        ssid = unescape_hex_ssid(raw_ssid)
                    if key_mgmt:
                        security = "open" if key_mgmt.upper() == "NONE" else key_mgmt

                if ssid:
                    code_sig, out_sig, _ = run_cmd(["wpa_cli", "-i", iface, "signal_poll"])
                    if code_sig == 0 and out_sig:
                        for line in out_sig.splitlines():
                            m_sig = re.match(r'^RSSI=(-?\d+)$', line.strip())
                            if m_sig:
                                rssi_val = int(m_sig.group(1))
                                if -9999 < rssi_val <= 0:
                                    signal = rssi_to_signal(rssi_val)
                                break

    if is_up and (ssid is None or signal is None):
        iw_ssid, iw_sig = get_iw_wifi_info(iface)
        if ssid is None and iw_ssid:
            ssid = iw_ssid
        if signal is None and iw_sig is not None:
            signal = iw_sig
        if ssid is None and isinstance(nc_info, dict) and isinstance(nc_info.get("SSID"), str) and nc_info.get("SSID").strip():
            ssid = nc_info["SSID"].strip()

    if ssid and signal is None:
        signal = 75
    elif signal is None:
        signal = 0

    return {
        "usable": usable,
        "backend": backend_w,
        "ssid": ssid,
        "signal": signal,
        "security": security,
    }

def netd_get_status():
    code_active, out_active, _ = run_cmd(["systemctl", "is-active", "systemd-networkd"])
    is_active = (code_active == 0 and out_active.strip() == "active")

    overall_state = "unknown"
    if is_active:
        code_nc, out_nc, _ = run_cmd(["networkctl", "--json=short"])
        if code_nc == 0:
            try:
                data = json.loads(out_nc)
                if isinstance(data, dict):
                    overall_state = data.get("OperationalState", "routable")
            except Exception:
                pass

    networkd_links = {}
    code_nc, out_nc, _ = run_cmd(["networkctl", "status", "--json=short"])
    if code_nc == 0:
        try:
            nc_data = json.loads(out_nc)
            entries = nc_data if isinstance(nc_data, list) else nc_data.get("Interfaces", [])
            for item in entries:
                ifname = item.get("Name")
                if ifname: networkd_links[ifname] = item
        except Exception:
            pass

    code_ip, out_ip, _ = run_cmd(["ip", "-j", "addr"])
    ip_links = []
    if code_ip == 0:
        try:
            parsed_links = json.loads(out_ip)
            if isinstance(parsed_links, list):
                ip_links = parsed_links
        except Exception:
            pass

    default_gateways = {}
    code_rt, out_rt, _ = run_cmd(["ip", "-j", "route"])
    if code_rt == 0:
        try:
            for r in json.loads(out_rt):
                if r.get("dst") == "default" and "dev" in r:
                    default_gateways[r["dev"]] = r.get("gateway", "")
        except Exception:
            pass

    link_dns = {}
    code_res, out_res, _ = run_cmd(["resolvectl", "status", "--json=short"])
    if code_res == 0:
        try:
            for item in json.loads(out_res):
                if "ifname" in item:
                    dns_list = [s["addressString"] for s in item.get("servers", []) if "addressString" in s]
                    link_dns[item["ifname"]] = dns_list
        except Exception:
            pass

    links = []
    for iface in ip_links:
        name = iface.get("ifname", "")
        if not name or name == "lo":
            continue

        flags = iface.get("flags", [])
        is_up = "UP" in flags
        is_carrier = "LOWER_UP" in flags
        operstate = iface.get("operstate", "UNKNOWN").lower()
        mac = iface.get("address", "")
        mtu = iface.get("mtu", 1500)

        link_type = "ether"
        if os.path.exists(f"/sys/class/net/{name}/wireless") or os.path.exists(f"/sys/class/net/{name}/phy80211"):
            link_type = "wlan"
        elif name.startswith("wg") or iface.get("link_type") == "wireguard":
            link_type = "wireguard"
        elif name.startswith("virbr") or name.startswith("br") or name.startswith("docker"):
            link_type = "bridge"

        ipv4_addrs = [a["local"] + "/" + str(a["prefixlen"]) for a in iface.get("addr_info", []) if a.get("family") == "inet" and a.get("local")]
        ipv6_addrs = [a["local"] + "/" + str(a["prefixlen"]) for a in iface.get("addr_info", []) if a.get("family") == "inet6" and a.get("local") and not a["local"].startswith("fe80")]

        nc_info = networkd_links.get(name, {})
        net_op_state = nc_info.get("OperationalState", operstate)

        status_label = net_op_state
        if not is_up: status_label = "down"
        elif not is_carrier: status_label = "no-carrier"
        elif net_op_state in ("routable", "configured") or (is_up and is_carrier and ipv4_addrs):
            status_label = "routable"

        rx_b, tx_b = get_link_traffic(name)

        links.append({
            "name": name,
            "type": link_type,
            "up": is_up,
            "carrier": is_carrier,
            "state": status_label,
            "mac": mac,
            "mtu": mtu,
            "rx_bytes": rx_b,
            "tx_bytes": tx_b,
            "ipv4": ipv4_addrs,
            "ipv6": ipv6_addrs,
            "gateway": default_gateways.get(name, ""),
            "dns": link_dns.get(name, [])
        })

    # Wi-Fi usability and per-interface metadata check
    link_up_map = {l["name"]: l["up"] for l in links}
    wifi_iface_set = {l["name"] for l in links if l["type"] == "wlan"}
    try:
        for entry in os.listdir("/sys/class/net"):
            if os.path.exists(f"/sys/class/net/{entry}/wireless") or os.path.exists(f"/sys/class/net/{entry}/phy80211"):
                wifi_iface_set.add(entry)
    except Exception:
        pass
    wifi_ifaces = sorted(wifi_iface_set)

    wifi_iface_info = {}
    for iface in wifi_ifaces:
        wifi_iface_info[iface] = get_netd_wifi_iface_info(
            iface,
            networkd_links.get(iface, {}),
            is_up=link_up_map.get(iface, False),
        )

    for link in links:
        if link["type"] == "wlan":
            w_info = wifi_iface_info.get(link["name"], {})
            w_ssid = w_info.get("ssid") if link["up"] else None
            link["ssid"] = w_ssid or ""
            link["signal"] = w_info.get("signal", 0) if (link["up"] and w_ssid) else 0
            link["security"] = (w_info.get("security") or "").lower() if (link["up"] and w_ssid) else ""

    is_online = any(l["state"] in ("routable", "connected") and l["ipv4"] for l in links)
    active_l = next((l["name"] for l in links if l["state"] in ("routable", "connected") and l["ipv4"]), None)

    primary_wlan = None
    if active_l and active_l in wifi_iface_info:
        primary_wlan = active_l
    elif wifi_ifaces:
        primary_wlan = next((i for i in wifi_ifaces if wifi_iface_info[i]["ssid"]), None)
        if not primary_wlan:
            primary_wlan = next((i for i in wifi_ifaces if wifi_iface_info[i]["usable"]), None)
        if not primary_wlan:
            primary_wlan = wifi_ifaces[0]

    wifi_usable = any(info["usable"] for info in wifi_iface_info.values())
    if primary_wlan and wifi_iface_info[primary_wlan]["backend"] != "none":
        backend_w = wifi_iface_info[primary_wlan]["backend"]
    else:
        backend_w = next(
            (wifi_iface_info[i]["backend"] for i in wifi_ifaces if wifi_iface_info[i]["backend"] != "none"),
            "none",
        )

    connected_obj = None
    if primary_wlan and wifi_iface_info[primary_wlan]["ssid"]:
        p_info = wifi_iface_info[primary_wlan]
        connected_obj = {
            "interface": primary_wlan,
            "ssid": p_info["ssid"],
            "signal": p_info["signal"],
        }
    else:
        for i in wifi_ifaces:
            if wifi_iface_info[i]["ssid"]:
                connected_obj = {
                    "interface": i,
                    "ssid": wifi_iface_info[i]["ssid"],
                    "signal": wifi_iface_info[i]["signal"],
                }
                break

    return {
        "backend": "systemd-networkd",
        "online": is_online,
        "active_link": active_l,
        "systemd_networkd": { "active": is_active, "operational_state": overall_state },
        "links": links,
        "wifi": {
            "available": wifi_usable,
            "interfaces": wifi_ifaces,
            "primary_interface": primary_wlan,
            "backend": backend_w,
            "connected": connected_obj
        }
    }

IWSCAN_TIMEOUT = 12.0
IWSCAN_POLL = 0.25
WPASCAN_TIMEOUT = 12.0
WPASCAN_POLL = 0.25


def iwd_scan_and_wait(target):
    """iwd scans asynchronously: poll the station state until scanning ends."""
    code, out, err = run_cmd(["iwctl", "station", target, "scan"], timeout=8)
    if code != 0:
        return False, err or out or "iwctl scan failed"

    deadline = time.monotonic() + IWSCAN_TIMEOUT
    while True:
        time.sleep(IWSCAN_POLL)
        code, out, _ = run_cmd(["iwctl", "station", target, "show"], timeout=6)
        scanning = None
        if code == 0:
            m = re.search(r'^\s*Scanning\s+(yes|no)\s*$', strip_ansi(out), re.MULTILINE)
            if m:
                scanning = (m.group(1) == "yes")
        if scanning is False:
            return True, None
        if scanning is None and code == 0:
            # iwd builds without the Settable "Scanning" property cannot be
            # polled; one settle interval is all the scan needs there.
            return True, None
        if time.monotonic() >= deadline:
            return False, "iwctl scan did not finish in time"


def wpa_scan_results(target):
    code, out, err = run_cmd(["wpa_cli", "-i", target, "scan"], timeout=8)
    if code != 0 or "FAIL" in out:
        return False, err or out or "wpa_cli scan failed", []

    deadline = time.monotonic() + WPASCAN_TIMEOUT
    while True:
        time.sleep(WPASCAN_POLL)
        code, out, err = run_cmd(["wpa_cli", "-i", target, "scan_results"], timeout=6)
        rows = [r for r in out.splitlines() if r and not r.startswith("bssid")]
        if code != 0:
            return False, err or out or "wpa_cli scan_results failed", []
        if rows:
            return True, None, rows
        if time.monotonic() >= deadline:
            return False, "wpa_cli scan did not finish in time", []


def wpa_security_from_flags(flags):
    flags = flags.lower()
    if "wpa3" in flags or "sae" in flags:
        return "wpa3"
    if "wpa2" in flags:
        return "wpa2"
    if "wpa" in flags:
        return "wpa"
    if "wep" in flags:
        return "wep"
    return "open"


def netd_wifi_scan(iface=None):
    wifi_info = netd_get_status()["wifi"]
    if not wifi_info["available"]:
        return {"success": False, "error": "Wireless is disabled or unavailable", "networks": []}

    target = iface or wifi_info["primary_interface"]
    if not target:
        return {"success": False, "error": "No wireless device to scan", "networks": []}
    run_cmd(["ip", "link", "set", target, "up"])

    backend_w = wifi_info.get("backend")
    networks = []

    if shutil.which("iwctl") and backend_w in ("iwd", "none"):
        ok, err = iwd_scan_and_wait(target)
        if not ok:
            return {"success": False, "error": err, "networks": []}
        code, out, err = run_cmd(["iwctl", "station", target, "get-networks"], timeout=6)
        if code != 0:
            return {"success": False, "error": err or out or "iwctl get-networks failed",
                    "networks": []}
        for line in out.splitlines():
            clean = strip_ansi(line).strip()
            if not clean or "Network name" in clean or "---" in clean:
                continue
            is_conn = clean.startswith(">") or clean.startswith("*")
            if is_conn:
                clean = clean[1:].strip()
            parts = re.split(r'\s{2,}', clean)
            if not parts or not parts[0].strip():
                continue
            name = parts[0].strip()
            sec = parts[1].strip() if len(parts) > 1 else "open"
            stars = parts[2].count("*") if len(parts) > 2 else 3
            networks.append({
                "ssid": name,
                "security": sec.lower(),
                "signal": int((stars / 5.0) * 100),
                "connected": is_conn,
            })
    elif shutil.which("wpa_cli") and backend_w in ("wpa_supplicant", "none"):
        ok, err, rows = wpa_scan_results(target)
        if not ok:
            return {"success": False, "error": err, "networks": []}
        for row in rows:
            parts = row.split("\t")
            if len(parts) < 5:
                continue
            flags = parts[3]
            ssid = parts[4]
            if not ssid:
                continue
            try:
                signal = rssi_to_signal(int(parts[2]))
            except Exception:
                signal = 0
            networks.append({
                "ssid": ssid,
                "security": wpa_security_from_flags(flags),
                "signal": signal,
                "connected": False,
            })
    else:
        return {"success": False, "error": "No wireless tool available", "networks": []}

    networks.sort(key=lambda x: (not x["connected"], -x["signal"]))
    return {"success": True, "networks": networks}

def netd_wifi_connect(ssid, passphrase=None, iface=None):
    wifi_info = netd_get_status()["wifi"]
    target = iface or wifi_info.get("primary_interface")
    if not target: return {"success": False, "error": "No wireless device"}

    run_cmd(["ip", "link", "set", target, "up"])
    time.sleep(0.3)

    backend_w = wifi_info.get("backend")
    if shutil.which("iwctl") and backend_w in ("iwd", "none"):
        # iwctl's built-in agent reads the passphrase from stdin; -P would put
        # it in /proc/<pid>/cmdline.
        code, out, err = run_cmd(
            ["iwctl", "station", target, "connect", ssid],
            timeout=30,
            input_data=(passphrase + "\n") if passphrase else None,
        )
        if code == 0:
            run_cmd(["networkctl", "reconfigure", target])
            run_cmd(["networkctl", "renew", target])
            return {"success": True, "message": f"Connected to {ssid}"}
        message = redact(err or out, passphrase) or "Wi-Fi connection failed"
        return {"success": False, "error": message, "message": message}
    if shutil.which("wpa_cli") and backend_w in ("wpa_supplicant", "none"):
        return {
            "success": False,
            "error": "Connecting with wpa_supplicant is not supported by this backend",
        }

    return {"success": False, "error": "No wireless tool available"}

def netd_wifi_disconnect(iface=None):
    wifi_info = netd_get_status()["wifi"]
    target = iface or wifi_info.get("primary_interface")
    if not target:
        return {"success": False, "error": "No wireless device to disconnect"}
    backend_w = wifi_info.get("backend")
    if shutil.which("iwctl") and backend_w in ("iwd", "none"):
        code, out, err = run_cmd(["iwctl", "station", target, "disconnect"])
        if code == 0:
            return {"success": True, "message": "Disconnected"}
        if backend_w == "iwd":
            return {"success": False, "message": err}
    if shutil.which("wpa_cli") and backend_w in ("wpa_supplicant", "none"):
        code, out, err = run_cmd(["wpa_cli", "-i", target, "disconnect"])
        return {"success": (code == 0), "message": "Disconnected" if code == 0 else (err or out)}
    return {"success": False, "error": "No wireless tool available"}

def netd_link_action(action, link_name):
    if action in ("connect", "up"):
        run_cmd(["ip", "link", "set", link_name, "up"])
        code, out, err = run_cmd(["networkctl", "up", link_name])
        if code != 0:
            return {"success": False, "action": action, "link": link_name,
                    "message": err or out}
        code, out, err = run_cmd(["networkctl", "reconfigure", link_name])
        if code != 0:
            code, out, err = run_cmd(["networkctl", "renew", link_name])
        if code != 0:
            return {"success": False, "action": action, "link": link_name,
                    "message": err or out}
        return {"success": True, "action": action, "link": link_name,
                "message": f"{link_name} connected"}
    elif action in ("disconnect", "down"):
        code, out, err = run_cmd(["networkctl", "down", link_name])
        if code != 0:
            return {"success": False, "action": action, "link": link_name,
                    "message": err or out}
        code_link, out_link, err_link = run_cmd(["ip", "link", "set", link_name, "down"])
        if code_link != 0:
            return {"success": False, "action": action, "link": link_name,
                    "message": err_link or out_link}
        return {"success": True, "action": action, "link": link_name,
                "message": f"{link_name} disconnected"}
    elif action == "reconfigure":
        code, out, err = run_cmd(["networkctl", "reconfigure", link_name])
        return {"success": (code == 0), "action": action, "link": link_name, "output": out if code == 0 else err}
    elif action == "renew":
        code, out, err = run_cmd(["networkctl", "renew", link_name])
        return {"success": (code == 0), "action": action, "link": link_name, "output": out if code == 0 else err}
    return {"success": False, "error": f"Unknown action {action}"}

# ==========================================
# Helper bridge: VPN, certificates, trust
# ==========================================

HELPER_BIN = "/usr/lib/niti/niti-helper"
HELPER_GROUPS = ("vpn", "vpn-read", "cert", "cert-read", "trust", "trust-read")
HELPER_TIMEOUT = 120
HELPER_STATUS_TIMEOUT = 5

HELPER_DETAILS = {
    "auth_required": {
        "vpn": "Для изменения VPN нужны права администратора.",
        "cert": "Для работы с сертификатами нужны права администратора.",
        "trust": "Для изменения доверенных сертификатов нужны права администратора.",
    },
    "not_installed": "strongSwan не установлен. Установите пакет strongswan.",
    "service_unavailable": "Служба strongSwan не запущена. Включите её: systemctl enable --now strongswan.service.",
    "invalid_arg": "Параметры неполны: проверьте обязательные поля.",
    "not_found": "Профиль или сертификат не найден. Обновите список.",
    "failed": "Не удалось выполнить операцию.",
}

HELPER_HELPER_MISSING = (
    "Служба niti-helper не установлена. Установите пакет plasma-niti."
)
HELPER_PKEXEC_MISSING = "pkexec недоступен, привилегированные операции невозможны."

HELPER_CODE_MAP = {
    "denied": "auth_required",
    "invalid_request": "failed",
    "invalid_arg": "invalid_arg",
    "not_found": "not_found",
    "conflict": "failed",
    "not_installed": "not_installed",
    "service_unavailable": "service_unavailable",
    "failed": "failed",
}

# The helper cannot appear in the middle of a process, so once it reports
# not_installed further calls are answered from this cache instead of spawning
# pkexec on every status poll.
_helper_state = {"skip": None}

_CERT_ID_RE = re.compile(r"^sha256:[0-9a-fA-F]{64}$")


def reset_helper_state():
    _helper_state["skip"] = None


def helper_error(code, group, detail=None):
    text = HELPER_DETAILS.get(code, HELPER_DETAILS["failed"])
    if isinstance(text, dict):
        text = text.get(group, HELPER_DETAILS["failed"])
    return {"ok": False, "error": code, "detail": detail or text}


def run_helper(group, action, payload=None, timeout=HELPER_TIMEOUT):
    """The only path to the privileged helper: one pkexec process per request."""
    if group not in HELPER_GROUPS:
        raise ValueError(f"unknown helper group {group}")

    skip = _helper_state["skip"]
    if skip is not None:
        return helper_error("not_installed", group, skip)

    if not os.access(HELPER_BIN, os.X_OK):
        _helper_state["skip"] = HELPER_HELPER_MISSING
        return helper_error("not_installed", group, HELPER_HELPER_MISSING)
    if not shutil.which("pkexec"):
        return helper_error("failed", group, HELPER_PKEXEC_MISSING)

    request = {"action": action}
    if payload is not None:
        request["payload"] = payload

    env = {k: v for k, v in os.environ.items() if k != "NITI_SECRET_B64"}
    try:
        res = subprocess.run(
            ["pkexec", HELPER_BIN, group],
            input=json.dumps(request),
            capture_output=True,
            text=True,
            timeout=timeout,
            env=env,
        )
    except subprocess.TimeoutExpired:
        return helper_error("failed", group, "Helper не ответил вовремя.")
    except OSError:
        _helper_state["skip"] = HELPER_HELPER_MISSING
        return helper_error("not_installed", group, HELPER_HELPER_MISSING)

    out = res.stdout.strip()
    reply = None
    if out:
        try:
            reply = json.loads(out)
        except ValueError:
            reply = None

    if not isinstance(reply, dict):
        if res.returncode in (126, 127):
            return helper_error("auth_required", group)
        if res.returncode != 0:
            return helper_error("failed", group, res.stderr.strip() or None)
        return helper_error("failed", group, "Некорректный ответ helper.")

    if reply.get("ok") is True:
        data = reply.get("data")
        return {"ok": True, "data": data if isinstance(data, dict) else {}}

    code = HELPER_CODE_MAP.get(reply.get("error"), "failed")
    detail = reply.get("detail")
    result = helper_error(code, group, detail if isinstance(detail, str) and detail else None)
    if code == "not_installed":
        _helper_state["skip"] = result["detail"]
    return result


def load_secret():
    """Decode NITI_SECRET_B64. Returns (secret, error_text); never logs it."""
    raw = os.environ.get("NITI_SECRET_B64")
    if not raw:
        return None, None
    try:
        decoded = base64.b64decode(raw, validate=True)
    except Exception:
        return None, "Секрет передан в неверном формате (NITI_SECRET_B64)."
    if not decoded:
        return None, None
    try:
        return decoded.decode("utf-8"), None
    except UnicodeDecodeError:
        return None, "Секрет передан в неверном формате (NITI_SECRET_B64)."


def redact(text, *secrets):
    if not text:
        return text
    for secret in secrets:
        if secret:
            text = text.replace(secret, "***")
    return text


def write_secret_file(content):
    fd, path = tempfile.mkstemp(prefix="niti-secret-")
    try:
        os.fchmod(fd, 0o600)
        os.write(fd, content.encode("utf-8"))
    finally:
        os.close(fd)
    return path


def valid_profile_id(profile_id):
    try:
        paths.check_id(profile_id)
        return True
    except ValueError:
        return False


def read_stdin_json():
    raw = sys.stdin.read() if not sys.stdin.isatty() else ""
    if not raw.strip():
        return None, "Тело запроса не передано в stdin."
    try:
        body = json.loads(raw)
    except ValueError:
        return None, "Тело запроса не является корректным JSON."
    if not isinstance(body, dict):
        return None, "Тело запроса должно быть JSON-объектом."
    return body, None


def vpn_status():
    res = run_helper("vpn-read", "status", timeout=HELPER_STATUS_TIMEOUT)
    if not res["ok"]:
        return res
    data = res["data"]
    return {
        "service": data.get("service") if isinstance(data.get("service"), dict) else {},
        "profiles": data.get("profiles") or [],
        "sas": data.get("sas") or [],
    }


def strongswan_installed():
    return shutil.which("swanctl") is not None


def vpn_summary(status=None):
    """Documented `status.vpn` value: vpn_status without profiles."""
    if status is None:
        status = vpn_status()
    if status.get("ok") is False:
        return {
            "installed": strongswan_installed(),
            "active": False,
            "established": 0,
            "connected": [],
            "error": status.get("detail", HELPER_DETAILS["failed"]),
        }
    service = status.get("service") or {}
    names = {}
    for profile in status.get("profiles") or []:
        if isinstance(profile, dict) and profile.get("id"):
            names[profile["id"]] = profile.get("name") or profile["id"]
    established = [sa for sa in status.get("sas") or [] if isinstance(sa, dict) and sa.get("state") == "ESTABLISHED"]
    connected = []
    for sa in established:
        sa_id = sa.get("id")
        if sa_id and sa_id not in [c["id"] for c in connected]:
            connected.append({"id": sa_id, "name": names.get(sa_id, sa_id)})
    return {
        "installed": bool(service.get("installed")),
        "active": bool(service.get("active")),
        "established": len(established),
        "connected": connected,
    }


def vpn_save(profile):
    res = run_helper("vpn", "save", profile)
    if not res["ok"]:
        return res
    return {"ok": True, "id": res["data"].get("id")}


def vpn_delete(profile_id):
    if not valid_profile_id(profile_id):
        return helper_error("invalid_arg", "vpn", "Недопустимый идентификатор профиля.")
    res = run_helper("vpn", "delete", {"id": profile_id})
    if not res["ok"]:
        return res
    return {"ok": True, "id": res["data"].get("id", profile_id)}


def vpn_connect(profile_id):
    if not valid_profile_id(profile_id):
        return helper_error("invalid_arg", "vpn", "Недопустимый идентификатор профиля.")
    res = run_helper("vpn", "connect", {"id": profile_id})
    if not res["ok"]:
        return res
    return {"ok": True, "id": res["data"].get("id", profile_id),
            "initiated": bool(res["data"].get("initiated"))}


def vpn_disconnect(profile_id):
    if not valid_profile_id(profile_id):
        return helper_error("invalid_arg", "vpn", "Недопустимый идентификатор профиля.")
    res = run_helper("vpn", "disconnect", {"id": profile_id})
    if not res["ok"]:
        return res
    return {"ok": True, "id": res["data"].get("id", profile_id),
            "terminated": bool(res["data"].get("terminated"))}


def vpn_diagnostics(profile_id):
    if not valid_profile_id(profile_id):
        return helper_error("invalid_arg", "vpn", "Недопустимый идентификатор профиля.")
    res = run_helper("vpn", "diagnostics", {"id": profile_id, "lines": 200})
    if not res["ok"]:
        return res
    return {"entries": res["data"].get("entries") or []}


def certs_list():
    res = run_helper("cert-read", "list")
    if not res["ok"]:
        return res
    return {
        "personal": res["data"].get("personal") or [],
        "ca": res["data"].get("ca") or [],
    }


def cert_import(body):
    filename = body.get("filename")
    content_b64 = body.get("content_b64")
    if not isinstance(filename, str) or not filename:
        return helper_error("invalid_arg", "cert", "Не указано имя файла сертификата.")
    if not isinstance(content_b64, str) or not content_b64:
        return helper_error("invalid_arg", "cert", "Содержимое сертификата не передано.")
    payload = {
        "filename": filename,
        "content_b64": content_b64,
        "kind": body.get("kind") or "auto",
    }
    secret, err = load_secret()
    if err:
        return helper_error("invalid_arg", "cert", err)
    if secret:
        payload["password"] = secret
    res = run_helper("cert", "import", payload)
    if not res["ok"]:
        return res
    return {"ok": True, "imported": res["data"].get("imported") or []}


def cert_delete(cert_id):
    if not isinstance(cert_id, str) or not _CERT_ID_RE.match(cert_id):
        return helper_error("invalid_arg", "cert", "Недопустимый идентификатор сертификата.")
    res = run_helper("cert", "delete", {"id": cert_id})
    if not res["ok"]:
        return res
    return {"ok": True, "id": res["data"].get("id", cert_id)}


def trust_list():
    res = run_helper("trust-read", "list")
    if not res["ok"]:
        return res
    return {"anchors": res["data"].get("anchors") or []}


def trust_add(cert_id):
    if not isinstance(cert_id, str) or not _CERT_ID_RE.match(cert_id):
        return helper_error("invalid_arg", "trust", "Недопустимый идентификатор сертификата.")
    res = run_helper("trust", "add", {"id": cert_id})
    if not res["ok"]:
        return res
    return {"ok": True, "id": res["data"].get("id", cert_id)}


def trust_remove(cert_id):
    if not isinstance(cert_id, str) or not _CERT_ID_RE.match(cert_id):
        return helper_error("invalid_arg", "trust", "Недопустимый идентификатор сертификата.")
    res = run_helper("trust", "remove", {"id": cert_id})
    if not res["ok"]:
        return res
    return {"ok": True, "id": res["data"].get("id", cert_id)}


SERVICE_ACTIONS = ("start", "stop", "restart", "reload", "enable", "disable")


def service_action(action):
    if action not in SERVICE_ACTIONS:
        return {"success": False, "error": f"Unknown service action {action}"}
    cmd = ["networkctl", "reload"] if action == "reload" else \
        ["systemctl", action, "systemd-networkd"]
    code, out, err = run_cmd(cmd, timeout=120)
    return {
        "success": code == 0,
        "action": action,
        "output": out if code == 0 else (err or out),
    }


def wifi_radio(state, backend_name):
    """NetworkManager only: `nmcli radio` needs no root, and the networkd/iwd
    path has no equivalent toggle, so it is refused instead of guessed."""
    if state not in ("on", "off"):
        return {"success": False, "error": "Аргумент wifi_radio должен быть on или off"}
    if backend_name != "NetworkManager":
        return {
            "success": False,
            "error": "Переключение радио поддерживается только через NetworkManager",
        }
    code, out, err = run_cmd(["nmcli", "radio", "wifi", state])
    return {
        "success": code == 0,
        "radio": state,
        "message": out if code == 0 else err,
    }


# ==========================================
# Dispatcher / Main Entry
# ==========================================

def open_settings(kcm_id=None):
    kcm = kcm_id or "kcm_networkmanagement"
    if shutil.which("systemsettings"):
        subprocess.Popen(
            ["systemsettings", kcm],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        return {"success": True}
    elif shutil.which("kcmshell6"):
        subprocess.Popen(
            ["kcmshell6", kcm],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        return {"success": True}
    return {"success": False, "error": "Settings app not found"}

def main():
    backend = detect_backend()

    if len(sys.argv) < 2 or sys.argv[1] in ("status", "get_status"):
        data = nm_get_status() if backend == "NetworkManager" else netd_get_status()
        data["vpn"] = vpn_summary()
        print(json.dumps(data, indent=2))
        return

    cmd = sys.argv[1]
    args = sys.argv[2:]

    def arg(index):
        value = args[index] if len(args) > index else ""
        return value if value != "" else None

    if cmd == "wifi_scan":
        iface = arg(0)
        res = nm_wifi_scan(iface) if backend == "NetworkManager" else netd_wifi_scan(iface)
        print(json.dumps(res))
    elif cmd == "wifi_connect":
        if len(sys.argv) < 3:
            print(json.dumps({"success": False, "error": "SSID required"}))
            return
        ssid = sys.argv[2]
        passphrase, secret_err = load_secret()
        if secret_err:
            print(json.dumps({"success": False, "error": secret_err}))
            return
        if not passphrase and niti_secrets.available():
            stored = niti_secrets.get(f"wifi:{ssid}", "psk")
            if stored:
                passphrase = stored
        if backend == "NetworkManager":
            res = nm_wifi_connect(ssid, passphrase)
        else:
            res = netd_wifi_connect(ssid, passphrase)
        if res.get("success") and passphrase and niti_secrets.available():
            niti_secrets.store(f"wifi:{ssid}", "psk", passphrase,
                               label=f"Wi-Fi: {ssid}")
        print(json.dumps(res))
    elif cmd == "wifi_disconnect":
        iface = arg(0)
        res = nm_wifi_disconnect(iface) if backend == "NetworkManager" else netd_wifi_disconnect(iface)
        print(json.dumps(res))
    elif cmd == "wifi_radio":
        print(json.dumps(wifi_radio(arg(0), backend)))
    elif cmd == "link_action":
        if len(sys.argv) < 4:
            print(json.dumps({"success": False, "error": "Action and link required"}))
            return
        action = sys.argv[2]
        link_name = sys.argv[3]
        res = nm_link_action(action, link_name) if backend == "NetworkManager" else netd_link_action(action, link_name)
        print(json.dumps(res))
    elif cmd == "service_action":
        if len(sys.argv) < 3:
            print(json.dumps({"success": False, "error": "Service action required"}))
            return
        print(json.dumps(service_action(sys.argv[2])))
    elif cmd == "vpn_status":
        print(json.dumps(vpn_status()))
    elif cmd == "vpn_save":
        body, err = read_stdin_json()
        if err:
            print(json.dumps(helper_error("invalid_arg", "vpn", err)))
            return
        secret, secret_err = load_secret()
        if secret_err:
            print(json.dumps(helper_error("invalid_arg", "vpn", secret_err)))
            return
        if secret:
            body["eap_secret"] = secret
        print(json.dumps(vpn_save(body)))
    elif cmd in ("vpn_delete", "vpn_connect", "vpn_disconnect", "vpn_diagnostics"):
        profile_id = arg(0)
        if profile_id is None:
            print(json.dumps(helper_error("invalid_arg", "vpn",
                                          "Не указан идентификатор профиля.")))
            return
        handler = {
            "vpn_delete": vpn_delete,
            "vpn_connect": vpn_connect,
            "vpn_disconnect": vpn_disconnect,
            "vpn_diagnostics": vpn_diagnostics,
        }[cmd]
        print(json.dumps(handler(profile_id)))
    elif cmd == "certs_list":
        print(json.dumps(certs_list()))
    elif cmd == "cert_import":
        body, err = read_stdin_json()
        if err:
            print(json.dumps(helper_error("invalid_arg", "cert", err)))
            return
        print(json.dumps(cert_import(body)))
    elif cmd == "cert_delete":
        cert_id = arg(0)
        if cert_id is None:
            print(json.dumps(helper_error("invalid_arg", "cert",
                                          "Не указан идентификатор сертификата.")))
            return
        print(json.dumps(cert_delete(cert_id)))
    elif cmd == "trust_list":
        print(json.dumps(trust_list()))
    elif cmd in ("trust_add", "trust_remove"):
        cert_id = arg(0)
        if cert_id is None:
            print(json.dumps(helper_error("invalid_arg", "trust",
                                          "Не указан идентификатор сертификата.")))
            return
        print(json.dumps(trust_add(cert_id) if cmd == "trust_add" else trust_remove(cert_id)))
    elif cmd == "open_settings":
        print(json.dumps(open_settings(arg(0))))
    elif cmd == "flush_dns":
        code, out, err = run_cmd(["resolvectl", "flush-caches"])
        if code != 0:
            code, out, err = run_cmd(["systemd-resolve", "--flush-caches"])
        print(json.dumps({"success": (code == 0), "output": out if code == 0 else err}))
    else:
        print(json.dumps({"error": f"Unknown command {cmd}"}))

if __name__ == "__main__":
    main()
