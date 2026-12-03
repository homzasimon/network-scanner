#!/usr/bin/env python3
"""Find responding IPv4 devices and collect identification clues on Ubuntu."""

import argparse
import errno
import html
import http.client
import ipaddress
import json
import re
import socket
import subprocess
import ssl
import sys
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

PORTS = (22, 53, 80, 443, 445, 631, 3389, 8080)
TCP_PASSES = 5


def command(*args):
    try:
        result = subprocess.run(args, capture_output=True, timeout=2, check=True)
        return result.stdout.decode(errors="replace").strip()
    except (OSError, subprocess.SubprocessError):
        return ""


def clean(text):
    return " ".join("".join(c if c.isprintable() else " " for c in text).split())[:100]


def load_vendors():
    vendors = {}
    try:
        with Path("/usr/share/ieee-data/oui.txt").open(errors="replace") as data:
            for line in data:
                match = re.match(r"^\s*([0-9A-Fa-f-]{8})\s+\(hex\)\s+(.+)", line)
                if match:
                    vendors[match[1].replace("-", ":").upper()] = clean(match[2])
    except OSError:
        pass
    return vendors


def web_title(sock, ip, port):
    # Reuse the successful probe so identification adds no TCP attempts.
    conn = http.client.HTTPConnection(ip, port, timeout=1)
    try:
        sock.settimeout(1)
        if port == 443:
            sock = ssl.create_default_context().wrap_socket(sock, server_hostname=ip)
        conn.sock = sock
        conn.request("GET", "/", headers={"Accept": "text/html", "Connection": "close"})
        response = conn.getresponse()
        if response.status == 200:
            body = response.read(32768).decode("utf-8", errors="replace")
            match = re.search(r"<title\b[^>]*>(.*?)</title\s*>", body, re.I | re.S)
            if match:
                return clean(html.unescape(match[1]))
    except (OSError, http.client.HTTPException):
        pass
    finally:
        conn.close()
    return ""


def identify(ip, title, vendors):
    names = command("getent", "hosts", ip).split()
    hostname = clean(names[1]) if len(names) >= 2 else ""
    neighbors = command("ip", "-4", "neigh", "show", "to", ip)
    match = re.search(r"\blladdr ((?:[0-9a-f]{2}:){5}[0-9a-f]{2})\b", neighbors, re.I)
    mac = match[1].upper() if match else ""
    vendor = vendors.get(mac[:8], "") if mac and not int(mac[:2], 16) & 2 else ""

    clues = " ".join((hostname, title, vendor)).lower()
    hints = (
        (r"raspberry[\s_-]*pi", "Raspberry Pi"),
        (r"\bprinter\b|laserjet|officejet|ecotank", "Printer"),
        (r"\brouter\b|openwrt|fritz!box", "Router"),
        (r"\bcamera\b|ipcam", "Network camera"),
        (r"diskstation|qnap", "Network storage"),
    )
    guess = next((label for pattern, label in hints if re.search(pattern, clues)), "Unknown")
    return {"device_guess": guess, "hostname": hostname, "mac": mac,
            "mac_vendor": vendor, "web_title": title}


WEB_PORTS = {80, 443, 8080}


def probe(ip, port, read_title):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(0.5)
            sock.connect((ip, port))
            title = web_title(sock, ip, port) if read_title else ""
            return "connected", title
    except ConnectionRefusedError:
        return "refused", ""
    except TimeoutError:
        return "timeout", ""
    except OSError as exc:
        return errno.errorcode.get(exc.errno, "other_error"), ""


def scan_host(ip, vendors):
    outcomes = {port: Counter() for port in PORTS}
    title = ""
    for attempt in range(TCP_PASSES):
        started = time.monotonic()
        for port in PORTS:
            read_title = port in WEB_PORTS and not title and not outcomes[port]["connected"]
            status, page = probe(ip, port, read_title)
            outcomes[port][status] += 1
            if page:
                title = page
        if attempt + 1 < TCP_PASSES:
            time.sleep(max(0, 1 - (time.monotonic() - started)))

    opened = []
    for port, counts in outcomes.items():
        if counts["connected"]:
            try:
                service = socket.getservbyport(port, "tcp")
            except OSError:
                service = "unknown"
            opened.append({"port": port, "likely_service": service,
                           "connections": counts["connected"]})

    evidence = []
    if opened:
        evidence.append("TCP connected")
    if any(counts["refused"] for counts in outcomes.values()):
        evidence.append("TCP refused")
    identity = identify(ip, title, vendors) if evidence else {}
    return {"ip": ip, "evidence": evidence, "open_tcp_ports": opened,
            "port_results": outcomes, **identity}


def show_progress(done, total):
    bar_width = 24
    filled = done * bar_width // total
    bar = "#" * filled + "-" * (bar_width - filled)
    digits = len(str(total))
    line = (f"[{bar}] {done * 100 // total:3d}%  "
            f"{done:>{digits}}/{total} IPs checked  |  {total - done:>{digits}} remaining")
    if sys.stderr.isatty():
        print("\r" + line, end="\n" if done == total else "", file=sys.stderr, flush=True)
    else:
        print(line, file=sys.stderr, flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", help="Single IPv4 address or subnet up to /24")
    parser.add_argument("--json", action="store_true", help="Print the full JSON report")
    args = parser.parse_args()
    try:
        network = ipaddress.IPv4Network(args.target)
    except ValueError as exc:
        parser.error(str(exc))
    if network.num_addresses > 256:
        parser.error("Use a /24 or smaller subnet.")

    hosts = [str(ip) for ip in network.hosts()]
    vendors = load_vendors()
    print(f"Scanning {len(hosts)} address(es), {TCP_PASSES} passes over {len(PORTS)} TCP ports per IP.",
          file=sys.stderr, flush=True)
    pool = ThreadPoolExecutor(max_workers=24)
    completed = {}
    show_progress(0, len(hosts))
    try:
        jobs = [pool.submit(scan_host, ip, vendors) for ip in hosts]
        for job in as_completed(jobs):
            result = job.result()
            completed[result["ip"]] = result
            show_progress(len(completed), len(hosts))
    finally:
        if len(completed) < len(hosts) and sys.stderr.isatty():
            print(file=sys.stderr, flush=True)
        pool.shutdown(wait=True, cancel_futures=True)
    results = [completed[ip] for ip in hosts]

    devices = [d for d in results if d["evidence"]]
    if args.json:
        print(json.dumps({"network": str(network), "addresses_checked": len(hosts),
                          "tcp_ports_checked": PORTS, "attempts_per_port": TCP_PASSES,
                          "devices": devices, "unconfirmed": [d for d in results if not d["evidence"]]},
                         indent=2))
        return
    for device in devices:
        print(f"{device['ip']}  |  Device guess: {device['device_guess']}")
        for key, label in (("hostname", "Hostname"), ("mac", "MAC"),
                           ("mac_vendor", "MAC vendor"), ("web_title", "Web title")):
            if device[key]:
                print(f"  {label}: {device[key]}")
        opened = ", ".join(f"{p['port']}/{p['likely_service']} ({p['connections']}/{TCP_PASSES})" for p in device["open_tcp_ports"])
        print(f"  Response: {', '.join(device['evidence'])}")
        print(f"  Open TCP ports: {opened or 'none found'}\n")
    print(f"{len(devices)} responding address(es) out of {len(hosts)} checked.")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        raise SystemExit(130)
    except OSError as exc:
        raise SystemExit(f"Scan failed: {exc}")
