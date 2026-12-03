import io
import json
import socket
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import patch

import network_scanner as scanner


class ScannerTests(unittest.TestCase):
    def test_probe_connects_to_local_listener(self):
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            status, title = scanner.probe("127.0.0.1", listener.getsockname()[1], False)
        self.assertEqual((status, title), ("connected", ""))

    def test_five_passes_report_mixed_responses(self):
        attempts = []
        title_requests = []

        def probe(ip, port, read_title):
            attempts.append(port)
            if port == 80:
                title_requests.append(read_title)
                if len(title_requests) == 1:
                    return "connected", "OfficeJet"
            return "refused", ""

        with patch.object(scanner, "probe", probe), patch.object(scanner.time, "sleep"), \
                patch.object(scanner, "command", return_value=""):
            result = scanner.scan_host("192.0.2.1", {})

        self.assertEqual(attempts, [22, 53, 80, 443, 445, 631, 3389, 8080] * 5)
        self.assertEqual(result["port_results"][80], {"connected": 1, "refused": 4})
        self.assertEqual(result["open_tcp_ports"][0]["connections"], 1)
        self.assertEqual(result["device_guess"], "Printer")
        self.assertEqual(title_requests, [True, False, False, False, False])
        self.assertEqual(result["evidence"], ["TCP connected", "TCP refused"])

    def test_cli_separates_progress_and_unconfirmed_results(self):
        out, err = io.StringIO(), io.StringIO()
        with patch.object(sys, "argv", ["network_scanner.py", "192.0.2.0/31", "--json"]), \
                patch.object(scanner, "probe", return_value=("timeout", "")), \
                patch.object(scanner.time, "sleep"), redirect_stdout(out), redirect_stderr(err):
            scanner.main()
        report = json.loads(out.getvalue())
        self.assertEqual(report["devices"], [])
        self.assertEqual([d["ip"] for d in report["unconfirmed"]], ["192.0.2.0", "192.0.2.1"])
        self.assertIn("0 remaining", err.getvalue())
        self.assertIn("100%", err.getvalue())

    def test_large_subnets_rejected_before_scanning(self):
        with patch.object(sys, "argv", ["network_scanner.py", "192.0.2.0/23"]), \
                redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as raised:
            scanner.main()
        self.assertEqual(raised.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
