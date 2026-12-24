from core.exceptions import InputError

def get_integer(prompt: str) -> int:
    try:
        return int(input(prompt))
    except ValueError:
        raise InputError("Please enter a valid integer") from None

def port_scanner_input():
    host = input("Enter Hostname or IP: ")
    option = int(input("Search by\n1. Range of ports\n2. Common ports\nchoose: "))
    if option == 1:
        start_port = get_integer("Enter start port: ")
        end_port = get_integer("Enter end port: ")
        return host,start_port,end_port,option
    elif option == 2:
        return host,None,None,option
    
def dns_lookup_input():
    host = input("Enter hostname or IP: ")
    return host

def whois_lookup_input():
    domain_name = input("Enter domain name: ")
    return domain_name

def ssl_inspection_input():
    url = input("Enter target url: ")
    return url

def http_input():
    return input("Enter URL or hostname: ").strip()

def ping_input():
    return input("Enter Hostname or IP Address: ").strip()

def traceroute_input():
    target = input("Enter target: ").strip()
    try:
        max_hops = int(
            input("Maximum hops [30]: ").strip() or "30"
        )

        timeout = float(
            input("Timeout in seconds [1]: ").strip() or "1"
        )

    except ValueError as e:
        raise InputError(
            "Invalid maximum hops or timeout."
        ) from e

    return target, max_hops, timeout