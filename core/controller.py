"""Connect the presentation layer to independent toolkit modules."""
from collections.abc import Callable
from dataclasses import dataclass

from modules.port_scanner.models import ScanResult
from modules.dns_lookup.models import DNSResult
from modules.whois_lookup.models import WHOISResult
from modules.ssl_inspect.models import SSLResult
from modules.http_analyzer.models import HTTPResult
from modules.ping.models import PingResult
from modules.traceroute.models import TracerouteResult
from modules.hash_utility.models import HashResult, HashVerificationResult
from cli import input as prompts
from cli import output as display
from cli.user_menu import query_type_menu
from core.exceptions import CoreException, InvalidOption
from core.reporting import export_result, ReportError
from modules.port_scanner.scanner import PortScanner
from modules.dns_lookup.dns_lookup import DNSLookup
from modules.whois_lookup.whois_lookup import WhoIsLookup
from modules.ssl_inspect.ssl_inspector import SSLInspection
from modules.http_analyzer.http_analyzer import HTTPAnalyzer
from modules.ping.ping import Ping
from modules.traceroute.traceroute import Traceroute
from modules.hash_utility.hash_utility import HashUtility


def handle_port_scan() -> ScanResult:
    host, start, end, option = prompts.port_scanner_input()
    result = PortScanner(host).scan(start, end, option)
    display.display_port_scan_result(result)
    return result


def handle_dns() -> DNSResult:
    result = DNSLookup(prompts.dns_lookup_input()).lookup()
    display.display_dns_lookup_result(result)
    return result


def handle_whois() -> WHOISResult:
    result = WhoIsLookup(prompts.whois_lookup_input()).lookup()
    display.display_whois_lookup_result(result)
    return result


def handle_ssl() -> SSLResult:
    result = SSLInspection(prompts.ssl_inspection_input()).inspect()
    display.display_ssl_inspection_result(result)
    return result


def handle_http() -> HTTPResult:
    result = HTTPAnalyzer().analyze(prompts.http_input())
    display.display_http_result(result)
    return result


def handle_ping() -> PingResult:
    result = Ping().analyze(prompts.ping_input())
    display.display_ping_result(result)
    return result


def handle_traceroute() -> TracerouteResult:
    target, max_hops, timeout = prompts.traceroute_input()
    result = Traceroute(max_hops, timeout).analyze(target)
    display.display_traceroute_result(result)
    return result


def handle_hash() -> HashResult | HashVerificationResult | None:
    operation = prompts.hash_input()
    if operation == 0:
        return None
    if operation not in (1, 2, 3, 4):
        raise InvalidOption("Invalid hash operation.")
    algorithm, source, expected = prompts.get_hash_parameters(operation)
    utility = HashUtility(algorithm)
    if operation == 1:
        result = utility.hash_text(source)
    elif operation == 2:
        result = utility.hash_file(source)
    elif operation == 3:
        result = utility.verify_text(source, expected)
    else:
        result = utility.verify_file(source, expected)
    if operation in (1, 2):
        display.display_hash_result(result)
    else:
        display.display_hash_verification_result(result)
    return result


@dataclass(frozen=True)
class MenuEntry:
    name: str
    handler: Callable[[], object]


MODULES = {
    1: MenuEntry("Port Scanner", handle_port_scan),
    2: MenuEntry("DNS Lookup", handle_dns),
    3: MenuEntry("WHOIS Lookup", handle_whois),
    4: MenuEntry("SSL Inspection", handle_ssl),
    5: MenuEntry("HTTP Header Analyzer", handle_http),
    6: MenuEntry("Ping Utility", handle_ping),
    7: MenuEntry("Traceroute Utility", handle_traceroute),
    8: MenuEntry("Hash Utility", handle_hash),
}
EXPORT_OPTION = 9


def core_handler() -> None:
    last_result = None
    last_module = ""
    options = {number: entry.name for number, entry in MODULES.items()}
    options[EXPORT_OPTION] = "Export last result (JSON)"
    while True:
        try:
            choice = query_type_menu(options)
            if choice == 0:
                print("Exiting...")
                break
            if choice == EXPORT_OPTION:
                if last_result is None:
                    raise ReportError("Run a module before exporting a result.")
                print(f"Last result: {last_module}. Reports may contain collected metadata.")
                filename = input("New JSON report path: ")
                path = export_result(last_module, last_result, filename)
                print(f"Report saved to: {path}")
                continue
            entry = MODULES.get(choice)
            if entry is None:
                raise InvalidOption()
            result = entry.handler()
            if result is not None:
                last_module, last_result = entry.name, result
        except CoreException as exc:
            print(f"Error: {display.safe_text(exc)}")
        except (KeyboardInterrupt, EOFError):
            print("\nExiting...")
            break
