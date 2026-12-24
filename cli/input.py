from core.exceptions import InputError, InvalidOption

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

def hash_input():

    print("\n========== HASH UTILITY ==========")
    print("1. Generate text hash")
    print("2. Generate file hash")
    print("3. Verify text hash")
    print("4. Verify file hash")
    print("0. Back")

    try:
        operation = int(input("\nChoice: "))
    except ValueError as e:
        raise InputError("Invalid integer input.") from e

    return operation

def get_hash_parameters(operation: int):

    print("\nSupported algorithms:")
    print("md5, sha1, sha224, sha256, sha384, sha512")
    print("sha3_256, sha3_512, blake2b, blake2s")

    algorithm = input("\nAlgorithm [sha256]: ").strip() or "sha256"

    if operation in (1, 3):
        source = input("Enter text: ")

    elif operation in (2, 4):
        source = input("Enter file path: ")

    else:
        raise InvalidOption("Invalid hash operation.")

    expected_hash = None

    if operation in (3, 4):
        expected_hash = input("Enter expected hash: ")

    return algorithm, source, expected_hash