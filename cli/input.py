from core.exceptions import InputError, InvalidOption
from modules.hash_utility.hash_utility import HashUtility
from modules.password_utility.models import PasswordConfig
from modules.reconnaissance.models import ReconConfig
from getpass import getpass


def get_integer(prompt: str, default: int | None = None) -> int:
    value = input(prompt)
    if default is not None and not value.strip():
        return default
    try:
        return int(value)
    except ValueError:
        raise InputError("Please enter a valid integer.") from None


def get_float(prompt: str, default: float | None = None) -> float:
    value = input(prompt)
    if default is not None and not value.strip():
        return default
    try:
        return float(value)
    except ValueError:
        raise InputError("Please enter a valid number.") from None


def port_scanner_input() -> tuple[str, int | None, int | None, int]:
    host = input("Enter Hostname or IP: ")
    option = get_integer("Search by\n1. Range of ports\n2. Common ports\nChoose: ")
    if option == 1:
        return host, get_integer("Enter start port: "), get_integer("Enter end port: "), option
    return host, None, None, option


def dns_lookup_input() -> str:
    return input("Enter hostname or IP: ")


def whois_lookup_input() -> str:
    return input("Enter domain name: ")


def ssl_inspection_input() -> str:
    return input("Enter target URL: ")


def http_input() -> str:
    return input("Enter URL or hostname: ")


def ping_input() -> str:
    return input("Enter Hostname or IP Address: ")


def traceroute_input() -> tuple[str, int, float]:
    target = input("Enter target: ")
    max_hops = get_integer("Maximum hops [30]: ", 30)
    timeout = get_float("Timeout in seconds [1]: ", 1.0)
    return target, max_hops, timeout


def hash_input() -> int:
    print("\n========== HASH UTILITY ==========")
    print("1. Generate text hash\n2. Generate file hash\n3. Verify text hash\n4. Verify file hash\n0. Back")
    return get_integer("\nChoice: ")


def get_hash_parameters(operation: int) -> tuple[str, str, str | None]:
    print("\nSupported algorithms:")
    print(", ".join(HashUtility.SUPPORTED_ALGORITHMS))
    algorithm = input("\nAlgorithm [sha256]: ").strip() or "sha256"
    if operation in (1, 3):
        source = input("Enter text: ")
    elif operation in (2, 4):
        source = input("Enter file path: ")
    else:
        raise InvalidOption("Invalid hash operation.")
    expected_hash = input("Enter expected hash: ") if operation in (3, 4) else None
    return algorithm, source, expected_hash

def get_password_generator_input() -> PasswordConfig:

    try:
        length = int(input("Password length [16]: ") or "16")
        count = int(input("Number of passwords [1]: ") or "1")

    except ValueError as e:
        raise InputError(
            "Length and count must be integers."
        ) from e

    uppercase = input(
        "Include uppercase letters? [Y/n]: "
    ).strip().lower() != "n"

    lowercase = input(
        "Include lowercase letters? [Y/n]: "
    ).strip().lower() != "n"

    digits = input(
        "Include digits? [Y/n]: "
    ).strip().lower() != "n"

    special = input(
        "Include special characters? [Y/n]: "
    ).strip().lower() != "n"

    exclude_ambiguous = input(
        "Exclude ambiguous characters? [y/N]: "
    ).strip().lower() == "y"

    return PasswordConfig(
        length=length,
        count=count,
        uppercase=uppercase,
        lowercase=lowercase,
        digits=digits,
        special=special,
        exclude_ambiguous=exclude_ambiguous
    )

def get_password_strength_input() -> str:
    return getpass("Enter password to analyze: ")

def get_reconnaissance_target() -> str:

    return input("Enter target (hostname or URL): ").strip()


def get_custom_reconnaissance_config() -> ReconConfig:

    print("\nSelect reconnaissance modules:\n")

    def select_module(name: str) -> bool:

        return input(
            f"Include {name}? [y/N]: "
        ).strip().lower() in ("y", "yes")

    return ReconConfig(
        dns=select_module("DNS Lookup"),
        whois=select_module("WHOIS Lookup"),
        ssl=select_module("SSL Inspection"),
        http=select_module("HTTP Header Analyzer"),
        port_scan=select_module("Port Scanner"),
        ping=select_module("Ping Utility"),
        traceroute=select_module("Traceroute Utility")
    )