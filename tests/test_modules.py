import hashlib
import io
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import MagicMock, patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from dns import resolver

from cli.input import get_integer, get_float, port_scanner_input
from cli.output import safe_text
from core.controller import MODULES, core_handler
from core.exceptions import CoreException, InputError
from core.reporting import export_result, ReportError
from modules.port_scanner.scanner import PortScanner
from modules.port_scanner.models import PortInfo
from modules.port_scanner.banner import BannerGrabber
from modules.dns_lookup.dns_lookup import DNSLookup
from modules.whois_lookup.whois_lookup import WhoIsLookup
from modules.ssl_inspect.ssl_inspector import SSLInspection
from modules.http_analyzer.http_analyzer import HTTPAnalyzer
from modules.http_analyzer.security_header import analyze_security_headers
from modules.ping.ping import Ping
from modules.traceroute.traceroute import Traceroute
from modules.hash_utility.hash_utility import HashUtility


class InputTests(unittest.TestCase):
    def test_invalid_numeric(self):
        for converter in (get_integer, get_float):
            with patch("builtins.input", return_value="abc"):
                with self.assertRaises(InputError):
                    converter("value")

    def test_defaults(self):
        with patch("builtins.input", return_value=""):
            self.assertEqual(get_integer("value", 30), 30)
            self.assertEqual(get_float("value", 1.0), 1.0)

    def test_scanner_invalid_option_shape(self):
        with patch("builtins.input", side_effect=["localhost", "7"]):
            self.assertEqual(port_scanner_input(), ("localhost", None, None, 7))

    def test_controller_recovers_from_invalid_inputs(self):
        with patch("builtins.input", side_effect=["abc", "99", "1", "localhost", "6", "8", "99", "9", "0"]):
            with redirect_stdout(io.StringIO()) as output:
                core_handler()
        self.assertEqual(len(MODULES), 10)
        self.assertGreaterEqual(output.getvalue().count("Error:"), 5)
        self.assertIn("Exiting", output.getvalue())

    def test_terminal_control(self):
        self.assertNotIn("\x1b", safe_text("\x1b[31m"))


class ScannerTests(unittest.TestCase):
    def test_invalid_inputs(self):
        scanner = PortScanner("localhost")
        for start, end, option in [(0, 10, 1), (10, 65536, 1), (5, 1, 1), (None, None, 1), (1, 2, 3)]:
            with self.subTest(option=option, start=start, end=end), self.assertRaises(CoreException):
                scanner.scan(start, end, option)

    def test_repeated_scan(self):
        scanner = PortScanner("localhost")
        with patch.object(scanner, "scan_port", side_effect=lambda ip, port: PortInfo(port, "unknown", "OPEN")), patch.object(BannerGrabber, "grab_banner", return_value=None):
            first = scanner.scan(1000, 1002, 1)
            second = scanner.scan(1003, 1003, 1)
            self.assertEqual(first.stats.port_count, 3)
            self.assertEqual(first.stats.open_port_count, 3)
            self.assertEqual([p.port for p in first.ports_info], [1000, 1001, 1002])
            self.assertEqual(second.stats.resolved_ip, "127.0.0.1")
            self.assertEqual(second.stats.port_count, 1)
            self.assertEqual(len(scanner.scan_ports("127.0.0.1", iter([80, 81]))), 2)

    def test_closed_result_is_success(self):
        scanner = PortScanner("localhost")
        with patch.object(scanner, "scan_port", return_value=None):
            result = scanner.scan(1, 1, 1)
        self.assertEqual(result.ports_info, [])
        self.assertEqual(result.stats.port_count, 1)

    def test_http_banner_split(self):
        sock = MagicMock()
        sock.recv.side_effect = [b"HTTP/1.1 200 OK\r\nSer", b"ver: LocalTest\r\n\r\n"]
        self.assertEqual(BannerGrabber("localhost", 1).grab_http_banner(sock), "LocalTest")


class LoopbackTests(unittest.TestCase):
    def test_local_http_and_tcp(self):
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Set-Cookie", "demo=value; HttpOnly; SameSite=Lax")
                self.end_headers()
            def log_message(self, *args):
                pass

        server = HTTPServer(("127.0.0.1", 0), Handler)
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            port = server.server_address[1]
            scanner = PortScanner("127.0.0.1")
            with patch.object(BannerGrabber, "grab_banner", return_value=None):
                scan = scanner.scan(port, port, 1)
            self.assertEqual(scan.ports_info[0].port, port)
            result = HTTPAnalyzer().analyze(f"http://127.0.0.1:{port}")
            self.assertEqual(result.status_code, 200)
            self.assertTrue(result.cookies[0].http_only)
            self.assertNotIn("set-cookie", result.headers)
        finally:
            server.shutdown()
            worker.join()
            server.server_close()


class DNSTests(unittest.TestCase):
    def test_direct_address(self):
        with patch("modules.dns_lookup.dns_lookup.resolver.resolve", return_value=["localhost."]) as resolve:
            result = DNSLookup("127.0.0.1").lookup()
        self.assertEqual(result.ptr_records, ["localhost."])
        self.assertEqual(resolve.call_args.args[1], "PTR")
        self.assertEqual(resolve.call_count, 1)

    def test_no_answer(self):
        with patch("modules.dns_lookup.dns_lookup.resolver.resolve", side_effect=resolver.NoAnswer):
            self.assertEqual(DNSLookup("example.test").lookup().a_records, [])

    def test_nxdomain(self):
        with patch("modules.dns_lookup.dns_lookup.resolver.resolve", side_effect=resolver.NXDOMAIN):
            with self.assertRaises(CoreException):
                DNSLookup("example.test").lookup()


class WHOISTests(unittest.TestCase):
    def test_multivalue_and_missing(self):
        with patch("modules.whois_lookup.whois_lookup.whois.whois", return_value={
            "domain_name": ["EXAMPLE.COM", "example.com"], "creation_date": [None, datetime(2020, 1, 2)],
            "name_servers": ["NS1.EXAMPLE.COM"], "registrar": None,
        }):
            result = WhoIsLookup("example.com").lookup()
        self.assertEqual(result.domain, "example.com")
        self.assertEqual(result.creation_date, "2020-01-02")
        self.assertIsNone(result.registrar)
        self.assertEqual(result.emails, [])

    def test_invalid_domain(self):
        with self.assertRaises(CoreException):
            WhoIsLookup("").lookup()


class SSLTests(unittest.TestCase):
    def test_invalid_targets(self):
        for target in ("http://example.com", "https://example.com:0", "https://example.com:65536", "https://[bad", ""):
            with self.subTest(target=target), self.assertRaises(CoreException):
                SSLInspection(target)._normalize_target()

    def test_default_port(self):
        self.assertEqual(SSLInspection("example.com")._normalize_target(), ("example.com", 443))

    def test_certificate_without_common_name(self):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(x509.NameOID.ORGANIZATION_NAME, "Local Test")])
        now = datetime.now(timezone.utc)
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                .public_key(key.public_key()).serial_number(1)
                .not_valid_before(now - timedelta(days=1))
                .not_valid_after(now + timedelta(days=30)).sign(key, hashes.SHA256()))
        result = SSLInspection("example.com")._parse_cert(cert.public_bytes(serialization.Encoding.DER), "example.com")
        self.assertIn("Local Test", result.subject)
        self.assertEqual(result.version, 3)


class HTTPTests(unittest.TestCase):
    def test_invalid_targets(self):
        for target in ("", "ftp://example.com", "https://example.com:0", "https://x:y@example.com"):
            with self.subTest(target=target), self.assertRaises(CoreException):
                HTTPAnalyzer().normalize_url(target)

    def test_headers(self):
        results = {r.name: r for r in analyze_security_headers({
            "X-Content-Type-Options": "bad", "Content-Security-Policy-Report-Only": "default-src 'self'",
        })}
        self.assertEqual(results["x-content-type-options"].status, "Warning")
        self.assertEqual(results["content-security-policy"].status, "Report Only")
        self.assertFalse(results["content-security-policy"].present)

    def test_cookie_attributes_no_value(self):
        response = MagicMock()
        response.raw.headers.getlist.return_value = ["session=SECRET; Secure; HttpOnly; SameSite=Lax", "malformed"]
        cookies = HTTPAnalyzer().analyze_cookies(response)
        self.assertEqual(len(cookies), 1)
        self.assertTrue(cookies[0].secure)
        self.assertTrue(cookies[0].http_only)
        self.assertNotIn("SECRET", repr(cookies))


class NativeUtilityTests(unittest.TestCase):
    def test_ping_windows(self):
        result = Ping().parse_windows("Packets: Sent = 4, Received = 4, Lost = 0 (0% loss),\nMinimum = 2ms, Maximum = 9ms, Average = 5ms")
        self.assertEqual(result, (4, 4, 0.0, 2.0, 5.0, 9.0))

    def test_ping_unreachable(self):
        result = Ping().parse_windows("Reply from 192.0.2.1: Destination host unreachable.\nPackets: Sent = 1, Received = 1, Lost = 0 (0% loss),")
        self.assertEqual(result[:3], (1, 0, 100.0))

    def test_ping_linux(self):
        result = Ping().parse_linux("4 packets transmitted, 3 received, 25% packet loss, time 100ms\nrtt min/avg/max/mdev = 1.1/2.2/3.3/0.1 ms")
        self.assertEqual(result, (4, 3, 25.0, 1.1, 2.2, 3.3))

    def test_traceroute_windows(self):
        hops = Traceroute().parse_windows("  1 <1 ms * 3 ms 192.0.2.1\n  2 * * * Request timed out.")
        self.assertEqual(hops[0].probes[0].latency, 0.5)
        self.assertIsNone(hops[0].probes[1].ip_address)
        self.assertEqual(len(hops[1].probes), 3)

    def test_traceroute_linux_annotation(self):
        route = Traceroute()
        output = " 1 192.0.2.1 2.1 ms 2.3 ms 2.4 ms\n 2 192.0.2.2 10.0 ms !H * *"
        with patch.object(route, "execute", return_value=("192.0.2.2", output)), patch("modules.traceroute.traceroute.platform.system", return_value="Linux"):
            result = route.analyze("example.test")
        self.assertFalse(result.reached_destination)
        self.assertEqual(result.hops[1].probes[0].annotation, "!H")

    def test_validation(self):
        for operation in (lambda: Ping(count=0), lambda: Traceroute(timeout=float("nan")), lambda: Ping().resolve_target(""), lambda: Traceroute().resolve_target("")):
            with self.assertRaises(CoreException):
                operation()


class HashTests(unittest.TestCase):
    def test_all_algorithms(self):
        for algorithm in HashUtility.SUPPORTED_ALGORITHMS:
            with self.subTest(algorithm=algorithm):
                self.assertEqual(HashUtility(algorithm).hash_text("hello").digest, hashlib.new(algorithm, b"hello").hexdigest())

    def test_file_and_verification(self):
        utility = HashUtility()
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "sample"
            path.write_bytes(b"hello" * 20000)
            expected = hashlib.sha256(path.read_bytes()).hexdigest()
            self.assertTrue(utility.verify_file(str(path), expected.upper()).matched)
            self.assertFalse(utility.verify_file(str(path), "0" * 64).matched)

    def test_empty_text_and_invalid(self):
        utility = HashUtility()
        self.assertEqual(utility.hash_text("").size_bytes, 0)
        for operation in (lambda: utility.hash_file(""), lambda: utility.verify_text("hello", None), lambda: HashUtility("bad")):
            with self.assertRaises(CoreException):
                operation()

    def test_export(self):
        result = HashUtility().hash_text("SECRET")
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "out.json"
            export_result("Hash Utility", result, str(path))
            data = json.loads(path.read_text())
            self.assertEqual(data["result"]["digest"], result.digest)
            self.assertNotIn("SECRET", path.read_text())
            with self.assertRaises(ReportError):
                export_result("Hash Utility", result, str(path))


if __name__ == "__main__":
    unittest.main()
