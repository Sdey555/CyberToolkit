from modules.hash_utility.models import (
    HashResult,
    HashVerificationResult
)

from modules.hash_utility.hash_utility import HashUtility


from modules.port_scanner.models import ScanResult
from modules.dns_lookup.models import DNSResult
from modules.whois_lookup.models import WHOISResult
from modules.ssl_inspect.models import SSLResult
from modules.http_analyzer.models import HTTPResult
from modules.ping.models import PingResult
from modules.traceroute.models import TracerouteResult
from modules.password_utility.models import PasswordGenerationResult
from modules.password_utility.models import PasswordStrengthResult
from modules.reconnaissance.models import ReconResult



def safe_text(value: object) -> str:
    """Render server-provided values without executing terminal controls."""
    return "".join(c if c.isprintable() else repr(c)[1:-1] for c in str(value))


def display_port_scan_result(scan_result: ScanResult) -> None:

    print("="*40)
    print(" "*7,"Port Scan Summary")
    print("="*40)

    print(f"\nTarget: {safe_text(scan_result.stats.target)}\nResolved IP: {scan_result.stats.resolved_ip}")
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
            latency = f"{port_info.latency * 1000:.2f} ms" if port_info.latency is not None else "N/A"
            print(f"{port_info.port:<8}"
                f"{port_info.service:<12}"
                f"{port_info.status:<16}"
                f"{latency:<18}"
                f"{safe_text(port_info.banner or 'N/A')}")

def display_section(record_type, records):
    print(f"\n{record_type}")
    print("-----------------")

    if records is None or records == [] or records == "":
        print("N/A")
    elif isinstance(records, (list, tuple, set)):
        for record in records:
            print(f"- {safe_text(record)}")
    else:
        print(safe_text(records))
    print("\n")

def display_dns_lookup_result(dns_lookup_result: DNSResult) -> None:
    print("="*40)
    print(" "*7,"DNS Lookup Summary")
    print("="*40)

    print(f"\nHostname : {safe_text(dns_lookup_result.hostname)}")

    display_section("A Records",dns_lookup_result.a_records)
    display_section("AAAA Records",dns_lookup_result.aaaa_records)
    display_section("MX Records",dns_lookup_result.mx_records)
    display_section("NS Records",dns_lookup_result.ns_records)
    display_section("CNAME Records",dns_lookup_result.cname_records)
    display_section("PTR Records",dns_lookup_result.ptr_records)

def display_whois_lookup_result(whois_lookup_result: WHOISResult) -> None:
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
    nameservers = sorted({value.lower() for value in whois_lookup_result.nameservers})
    display_section("Name Servers", nameservers)
    display_section("Country", whois_lookup_result.country)
    display_section("Organisation", whois_lookup_result.organization)

    display_section("DNSSEC", whois_lookup_result.dnssec)
    display_section("Emails", whois_lookup_result.emails)
    print("="*40)
    print(f"WHOIS Lookup completed in: {whois_lookup_result.timetaken:.2f} s")
    print("="*40,"\n")

def display_ssl_inspection_result(ssl_result: SSLResult) -> None:
    print("="*40)
    print(" "*7,"SSL Inspection Summary")
    print("="*40)

    display_section("Hostname: ", ssl_result.hostname)
    display_section("Version: ", ssl_result.version)
    display_section("Serial No.: ", ssl_result.serial_no)
    display_section("Certificate Signature Algorithm: ", ssl_result.signature_algorithm)

    display_section("Public Key Algorithm: ", ssl_result.public_key_algorithm)
    display_section("Issuer: ", ssl_result.issuer)
    display_section("Issued on: ", ssl_result.issued_on)
    display_section("Expires on: ", ssl_result.expires_on)
    display_section("Days remaining to expire: ", ssl_result.days_remaining)
    display_section("Subject: ",ssl_result.subject)

    display_section("SAN: ", ssl_result.san)

    print("="*40)
    print(f"SSL Inspection completed in: {ssl_result.inspection_time:.2f} s")
    print("="*40,"\n")

def display_http_result(result: HTTPResult) -> None:

    print("\n========== HTTP ANALYSIS ==========")

    print(f"Target        : {safe_text(result.target)}")
    print(f"Final URL     : {safe_text(result.final_url)}")
    print(f"Status        : {result.status_code} {safe_text(result.reason)}")
    print(f"Server        : {safe_text(result.headers.get('server', 'Unknown'))}")
    print(f"Response Time : {result.response_time:.2f} ms")
    print(f"Redirect Count: {result.redirect_count}")

    print("\n========== RESPONSE HEADERS ==========")

    for name, value in result.headers.items():
        print(f"{safe_text(name)}: {safe_text(value)}")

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
                f"{safe_text(cookie.name):<25}"
                f"{'Yes' if cookie.secure else 'No':<10}"
                f"{'Yes' if cookie.http_only else 'No':<12}"
                f"{safe_text(cookie.same_site or 'Not set'):<12}"
            )

    print("\n========== REDIRECT CHAIN ==========")

    if not result.redirects:
        print("No redirects detected.")
    else:
        for redirect in result.redirects:
            print(f"[{redirect.status_code}] {safe_text(redirect.url)}")
            print(f"    -> {safe_text(redirect.location)}")

        print(f"[{result.status_code}] {safe_text(result.final_url)}")

def display_ping_result(result: PingResult) -> None:

    print("\n========== PING ANALYSIS ==========")

    print(f"Target           : {safe_text(result.target)}")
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

def display_traceroute_result(result: TracerouteResult) -> None:

    print("\n========== TRACEROUTE RESULT ==========")

    print(f"Target              : {safe_text(result.target)}")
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
            f"{probe.latency:g} ms{' ' + probe.annotation if probe.annotation else ''}"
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

def display_hash_result(result: HashResult):

    print("\n========== HASH RESULT ==========")

    print(f"Algorithm      : {result.algorithm.upper()}")
    print(f"Source         : {safe_text(result.source)}")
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

def display_password_generation(
    result: PasswordGenerationResult
) -> None:

    print("\n========== Generated Passwords ==========\n")

    for index, password in enumerate(result.passwords, start=1):
        print(f"{index:>3}. {password}")

    print("\n--------------- Summary ----------------")
    print(f"Password length : {result.length}")
    print(f"Password count  : {result.count}")
    print(f"Character pool  : {result.pool_size}")
    print(f"Generation time : {result.total_time * 1000:.3f} ms")
    print("----------------------------------------")

def display_password_strength(
    result: PasswordStrengthResult
) -> None:

    print("\n========== Password Strength Analysis ==========\n")

    print(f"Password length   : {result.length}")
    print(f"Uppercase letters : {'Yes' if result.uppercase else 'No'}")
    print(f"Lowercase letters : {'Yes' if result.lowercase else 'No'}")
    print(f"Digits            : {'Yes' if result.digits else 'No'}")
    print(f"Special characters: {'Yes' if result.special else 'No'}")
    print(f"Character pool    : {result.pool_size}")
    print(f"Estimated entropy : {result.estimated_entropy:.2f} bits")

    filled = result.score // 5
    bar = "#" * filled + "-" * (20 - filled)

    print(f"\nStrength score    : [{bar}] {result.score}/100")
    print(f"Classification    : {result.strength}")

    print("\n---------------- Warnings ----------------")

    if result.warnings:
        for warning in result.warnings:
            print(f"[!] {warning}")
    else:
        print("No obvious weaknesses detected.")

    print("\n--------------- Suggestions --------------")

    if result.suggestions:
        for suggestion in result.suggestions:
            print(f"[*] {suggestion}")
    else:
        print("No additional suggestions.")

    print(f"\nAnalysis time: {result.total_time * 1000:.3f} ms")
    print("Note: Strength and entropy are heuristic estimates.")
    print("------------------------------------------")

def display_reconnaissance(result: ReconResult) -> None:

    print("\n" + "=" * 65)
    print("UNIFIED RECONNAISSANCE REPORT")
    print("=" * 65)

    print(f"Target       : {result.target}")
    print(f"Hostname     : {result.hostname}")
    print(f"Resolved IP  : {result.resolved_ip or 'Unavailable'}")
    print(f"Total Tasks  : {result.total_tasks}")
    print(f"Successful   : {result.successful_tasks}")
    print(f"Failed       : {result.failed_tasks}")
    print(f"Total Time   : {result.total_time:.3f} s")

    print("\n" + "-" * 65)

    print(f"{'Module':<28}{'Status':<15}{'Time (s)':>12}")

    print("-" * 65)

    for task in result.tasks:

        status = "Success" if task.success else "Failed"

        print(
            f"{task.module:<28}"
            f"{status:<15}"
            f"{task.total_time:>12.3f}"
        )

    print("-" * 65)

    failed_tasks = [
        task for task in result.tasks
        if not task.success
    ]

    if failed_tasks:

        print("\nFailed Operations:")

        for task in failed_tasks:

            error = task.error or "Unknown error"

            if len(error) > 150:
                error = error[:147] + "..."

            print(f"\n{task.module}:")
            print(f"  {error}")

    print("\n" + "=" * 65)