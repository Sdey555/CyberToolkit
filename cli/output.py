def display_port_scan_result(scan_result):
    
    print("="*40)
    print(" "*7,"Port Scan Summary")
    print("="*40)

    print(f"\nTarget: {scan_result.stats.target}\nResolved IP: {scan_result.stats.resolved_ip}")
    print("\n-----------------------------------------------------")
    print(f"\nPorts scanned: {scan_result.stats.port_count}"
          f"\nOpen Ports: {scan_result.stats.open_port_count}"
          f"\nTime elapsed: {scan_result.stats.total_time:.2f} s\n")

    if not scan_result.ports_info:
        print("No port is open!")
    else:
        print(f"{'Port':<8}{'Service':<12}{'Status':<16}{'Latency':<18}{'Banner'}")
        print("---------------------------------------------------------------------")
        for port_info in scan_result.ports_info:
            print(f"{port_info.port:<8}"
                f"{port_info.service:<12}"
                f"{port_info.status:<16}"
                f"{port_info.latency*1000:.2f} ms{'':<12}"
                f"{port_info.banner}")
            
def display_section(record_type, records):
    if not records:
        return
    print(f"\n{record_type}")
    print("-----------------")

    if isinstance(records, (list, tuple, set)):
        for record in records:
            print(f"• {record}")
    else:
        print(records)
    print("\n")

def display_dns_lookup_result(dns_lookup_result):
    print("="*40)
    print(" "*7,"DNS Lookup Summary")
    print("="*40)

    print(f"\nHostname : {dns_lookup_result.hostname}")
    
    display_section("A Records",dns_lookup_result.a_records)
    display_section("AAAA Records",dns_lookup_result.aaaa_records)
    display_section("MX Records",dns_lookup_result.mx_records)
    display_section("NS Records",dns_lookup_result.ns_records)
    display_section("CNAME Records",dns_lookup_result.cname_records)
    display_section("PTR Records",dns_lookup_result.ptr_records)

def display_whois_lookup_result(whois_lookup_result):
    print("="*40)
    print(" "*7,"WHOIS Lookup Summary")
    print("="*40)

    display_section("Domain Name", whois_lookup_result.domain)
    display_section("Registrar", whois_lookup_result.registrar)
    display_section("Registrar URL", whois_lookup_result.registrar_url)
    display_section("WHOIS Server", whois_lookup_result.whois_server)
    display_section("Creation Date", whois_lookup_result.creation_date)
    display_section("Expiration Date", whois_lookup_result.expiration_date)
    display_section("Updated Date", whois_lookup_result.updated_date)
    status = sorted({
        value.split(maxsplit=1)[0] for value in (whois_lookup_result.status or [])
    })
    display_section("Status", status)
    nameservers = {value.lower() for value in whois_lookup_result.nameservers}
    display_section("Name Servers", nameservers)
    display_section("Country", whois_lookup_result.country)
    display_section("Organisation", whois_lookup_result.organization)
    
    display_section("DNSSEC", whois_lookup_result.dnssec)
    display_section("Emails", whois_lookup_result.emails)
    print("="*40)
    print(f"WHOIS Lookup completed in: {whois_lookup_result.timetaken:.2f} s")
    print("="*40,"\n")

def display_ssl_inspection_result(ssl_result):
    print("="*40)
    print(" "*7,"SSL Inspection Summary")
    print("="*40)

    display_section("Hostname: ", ssl_result.hostname)
    display_section("Version: ", ssl_result.version)
    display_section("Serial No.: ", ssl_result.serial_no)
    display_section("Certificate Signature Algorithm: ", ssl_result.signature_algorithm)
    
    display_section("Issuer: ", ssl_result.issuer)
    display_section("Issued on: ", ssl_result.issued_on)
    display_section("Expires on: ", ssl_result.expires_on)
    display_section("Days remaining to expire: ", ssl_result.days_remaining)
    display_section("Subject: ",ssl_result.subject)

    display_section("SAN: ", ssl_result.san)

    print("="*40)
    print(f"SSL Inspection completed in: {ssl_result.inspection_time:.2f} s")
    print("="*40,"\n")

def display_http_result(result) -> None:

    print("\n========== HTTP ANALYSIS ==========")

    print(f"Target        : {result.target}")
    print(f"Final URL     : {result.final_url}")
    print(f"Status        : {result.status_code} {result.reason}")
    print(f"Server        : {result.headers.get('server', 'Unknown')}")
    print(f"Response Time : {result.response_time:.2f} ms")
    print(f"Redirect Count: {result.redirect_count}")

    print("\n========== RESPONSE HEADERS ==========")

    for name, value in result.headers.items():
        print(f"{name}: {value}")

    print("\n========== SECURITY HEADERS ==========")

    for header in result.security_headers:
        print(f"{header.name:<30} {header.status:<12}")

    print("\n========== COOKIE ANALYSIS ==========")

    if not result.cookies:
        print("No cookies found.")
    else:
        print(
            f"{'Name':<25}"
            f"{'Secure':<10}"
            f"{'HttpOnly':<12}"
            f"{'SameSite':<12}"
        )

        print("-" * 59)

        for cookie in result.cookies:
            print(
                f"{cookie.name:<25}"
                f"{'Yes' if cookie.secure else 'No':<10}"
                f"{'Yes' if cookie.http_only else 'No':<12}"
                f"{cookie.same_site or 'Not set':<12}"
            )

    print("\n========== REDIRECT CHAIN ==========")

    if not result.redirects:
        print("No redirects detected.")
    else:
        for redirect in result.redirects:
            print(f"[{redirect.status_code}] {redirect.url}")
            print(f"    -> {redirect.location}")

        print(f"[{result.status_code}] {result.final_url}")

def display_ping_result(result) -> None:

    print("\n========== PING ANALYSIS ==========")

    print(f"Target           : {result.target}")
    print(f"Resolved IP      : {result.resolved_ip}")
    print(f"Reachable (ICMP) : {'Yes' if result.reachable else 'No'}")

    print("\n========== PACKET STATISTICS ==========")

    print(f"Packets Sent     : {result.packets_sent}")
    print(f"Packets Received : {result.packets_received}")
    print(f"Packets Lost     : "
          f"{result.packets_sent - result.packets_received}")
    print(f"Packet Loss      : {result.packet_loss:.2f}%")

    print("\n========== LATENCY STATISTICS ==========")

    if result.avg_latency is not None:
        print(f"Minimum : {result.min_latency:.2f} ms")
        print(f"Average : {result.avg_latency:.2f} ms")
        print(f"Maximum : {result.max_latency:.2f} ms")
    else:
        print("No latency statistics available.")

def display_traceroute_result(result):

    print("\n========== TRACEROUTE RESULT ==========")

    print(f"Target              : {result.target}")
    print(f"Resolved IP         : {result.resolved_ip}")
    print(f"Hops recorded       : {len(result.hops)}")
    print(f"Destination reached : "
          f"{'Yes' if result.reached_destination else 'No'}")
    print(f"Execution time      : {result.total_time:.2f} s")

    print()

    print(
        f"{'Hop':<6}"
        f"{'Probe 1':<12}"
        f"{'Probe 2':<12}"
        f"{'Probe 3':<12}"
        f"{'IP Address'}"
    )

    print("-" * 75)

    for hop in result.hops:

        latencies = [
            f"{probe.latency:g} ms"
            if probe.latency is not None else "*"
            for probe in hop.probes
        ]

        while len(latencies) < 3:
            latencies.append("-")

        ips = list(dict.fromkeys(
            probe.ip_address
            for probe in hop.probes
            if probe.ip_address is not None
        ))

        address = ", ".join(ips) if ips else "Request timed out"

        print(
            f"{hop.hop:<6}"
            f"{latencies[0]:<12}"
            f"{latencies[1]:<12}"
            f"{latencies[2]:<12}"
            f"{address}"
        )

    print("-" * 75)

    if not result.reached_destination:
        print("Destination was not reached by traceroute.")
        print("This does not necessarily indicate an offline host.")

from modules.hash_utility.models import (
    HashResult,
    HashVerificationResult
)

from modules.hash_utility.hash_utility import HashUtility


def display_hash_result(result: HashResult):

    print("\n========== HASH RESULT ==========")

    print(f"Algorithm      : {result.algorithm.upper()}")
    print(f"Source         : {result.source}")
    print(f"Source type    : {result.source_type}")
    print(f"Size           : {result.size_bytes:,} bytes")
    print(f"Digest         : {result.digest}")
    print(f"Execution time : {result.total_time:.6f} s")

    if result.algorithm in HashUtility.LEGACY_ALGORITHMS:
        print("\nWARNING: Insecure legacy hashing algorithm.")
        print("Use only for legacy checksum compatibility.")


def display_hash_verification_result(
    result: HashVerificationResult
):

    display_hash_result(result.hash_result)

    print("\n========== VERIFICATION ==========")

    print(f"Expected hash : {result.expected_hash}")
    print(f"Computed hash : {result.hash_result.digest}")
    print(f"Matched       : {'Yes' if result.matched else 'No'}")

    if result.matched:
        print("\nHash verification successful.")
    else:
        print("\nHash verification failed.")