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
