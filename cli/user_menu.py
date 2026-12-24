from collections.abc import Mapping

from cli.input import get_integer
from core.version import VERSION

def password_utility_menu() -> None:

    print("\n========== Password Utility ==========")
    print("1. Generate Passwords")
    print("2. Analyze Password Strength")
    print("0. Back to Main Menu")

def query_type_menu(options: Mapping[int, str]) -> int:
    print("=" * 40)
    print(f"CyberToolkit v{VERSION}".center(40))
    print("A Python Cybersecurity Tool".center(40))
    print("=" * 40)
    for number, name in options.items():
        print(f"\n{number}. {name}")
    print("\n0. Exit\n")
    return get_integer("Choice: ")
