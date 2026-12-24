from modules.port_scanner.scanner import PortScanner
from modules.dns_lookup.dns_lookup import DNSLookup
from modules.whois_lookup.whois_lookup import WhoIsLookup
from modules.ssl_inspect.ssl_inspector import SSLInspection
from modules.http_analyzer.http_analyzer import HTTPAnalyzer
from modules.ping.ping import Ping
from modules.traceroute.traceroute import Traceroute
from modules.hash_utility.hash_utility import HashUtility

from cli.input import (port_scanner_input,
                        dns_lookup_input,
                        whois_lookup_input,
                        ssl_inspection_input,
                        http_input,
                        ping_input,
                        traceroute_input,
                        hash_input,
                        get_hash_parameters)       
from cli.output import (display_port_scan_result,
                        display_dns_lookup_result,
                        display_whois_lookup_result,
                        display_ssl_inspection_result,
                        display_http_result,
                        display_ping_result,
                        display_traceroute_result,
                        display_hash_result,
                        display_hash_verification_result)
from cli.user_menu import queryTypeMenu
from core.exceptions import CoreException, InvalidOption

def core_handler():
    while(True):
        try:
            choice = queryTypeMenu()
            if choice == 1:
                host, start, end, opt = port_scanner_input()
                port_scanner = PortScanner(host)

                result = port_scanner.scan(start_port=start,end_port=end,option=opt)
                if result:
                    display_port_scan_result(result)
                else:
                    print("Scan Aborted due to error!!")
            elif choice == 2:
                host = dns_lookup_input()
                DNS_lookup = DNSLookup(host)
                result = DNS_lookup.lookup()
                display_dns_lookup_result(result)
            elif choice == 3:
                domain_name = whois_lookup_input()
                whoislookup = WhoIsLookup(domain_name)
                result = whoislookup.lookup()
                display_whois_lookup_result(result)
            elif choice == 4:
                url = ssl_inspection_input()
                sslInspection = SSLInspection(url)
                result = sslInspection.inspect()
                display_ssl_inspection_result(result)

            elif choice == 5:
                target = http_input()
                analyzer = HTTPAnalyzer()
                result = analyzer.analyze(target)
                display_http_result(result)

            elif choice == 6:
                target = ping_input()
                pingAnalyzer = Ping()
                result = pingAnalyzer.analyze(target)
                display_ping_result(result)

            elif choice == 7:
                target, max_hops, timeout = traceroute_input()
                traceroute_analyzer = Traceroute(max_hops,timeout)
                result = traceroute_analyzer.analyze(target)
                display_traceroute_result(result)

            elif choice == 8:

                operation = hash_input()

                if operation == 0:
                    continue

                algorithm, source, expected_hash = get_hash_parameters(
                    operation
                )

                hash_utility = HashUtility(algorithm)

                if operation == 1:
                    result = hash_utility.hash_text(source)
                    display_hash_result(result)

                elif operation == 2:
                    result = hash_utility.hash_file(source)
                    display_hash_result(result)

                elif operation == 3:
                    result = hash_utility.verify_text(
                        source,
                        expected_hash
                    )
                    display_hash_verification_result(result)

                elif operation == 4:
                    result = hash_utility.verify_file(
                        source,
                        expected_hash
                    )
                    display_hash_verification_result(result)

            elif choice == 0:
                print("Exiting...")
                break
            else:
                raise InvalidOption
        except CoreException as e:
            print(e)