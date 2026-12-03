# Network Scanner

A Python command-line tool for finding responding IPv4 devices on an authorized network. It checks eight common TCP ports five times per address and reports how often each port accepted a connection. Up to 24 addresses are checked concurrently.

## Quick start

On Ubuntu with Python 3.9 or newer:

```bash
git clone https://github.com/homzasimon/network-scanner.git
cd network-scanner
python3 network_scanner.py 127.0.0.1
```

The scanner uses the Python standard library. On Ubuntu it also uses `getent` for hostnames and `ip` for neighbor information. Install `ieee-data` with `sudo apt install ieee-data` if you want MAC vendor names from a local database.

## Scan your network

Run `ip -4 route` to find your connected subnet. Replace the sample addresses below with your own. The scanner accepts a single IPv4 address or a subnet with at most 256 addresses.

```bash
python3 network_scanner.py 192.168.1.10
python3 network_scanner.py 192.168.1.0/24
python3 network_scanner.py 192.168.1.0/24 --json > scan.json
```

Progress goes to standard error. Each update counts addresses for which all five passes and any identification steps have finished. The JSON report on standard output includes both responding devices and unconfirmed addresses, with per-port outcome counts.

## Read the results

An entry such as `22/ssh (4/5)` means four of the five attempts established a TCP connection on port 22. Service names come from the system's port database. The eight checked ports are **22, 53, 80, 443, 445, 631, 3389 and 8080**.

- A successful connection or an explicit TCP refusal counts as evidence of a response. Devices that silently filter all eight ports can appear as unconfirmed.
- Device guesses use the hostname, MAC vendor and web page title when available. MAC information typically requires a neighbor on the same local link. Locally administered MAC addresses are excluded from vendor matching.
- Web titles are read from the root page on an already-open connection to port 80, 443 or 8080. HTTPS certificate verification is enabled. Missing clues yield an unknown device type.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

The tests use simulated responses and a loopback listener. They can run without access to your LAN.

## License

[MIT License](LICENSE)
