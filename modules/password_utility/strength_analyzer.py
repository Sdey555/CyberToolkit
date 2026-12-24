import math
import re
import string

from time import perf_counter

from .models import PasswordStrengthResult
from .exceptions import PasswordValidationError


class PasswordStrengthAnalyzer:

    MAX_LENGTH = 1024

    COMMON_PASSWORDS = {
        "password",
        "password123",
        "123456",
        "12345678",
        "123456789",
        "qwerty",
        "qwerty123",
        "admin",
        "admin123",
        "letmein",
        "welcome",
        "iloveyou",
        "abc123",
        "1234567890"
    }

    SEQUENCES = (
        string.ascii_lowercase,
        string.digits,
        "qwertyuiop",
        "asdfghjkl",
        "zxcvbnm"
    )

    def validate_password(self, password: str) -> None:

        if not isinstance(password, str):
            raise PasswordValidationError(
                "Password must be a string."
            )

        if not password:
            raise PasswordValidationError(
                "Password cannot be empty."
            )

        if len(password) > self.MAX_LENGTH:
            raise PasswordValidationError(
                f"Password cannot exceed {self.MAX_LENGTH} characters."
            )

    def has_sequence(self, password: str) -> bool:

        password = password.lower()

        for sequence in self.SEQUENCES:

            for index in range(len(sequence) - 2):

                pattern = sequence[index:index + 3]

                if pattern in password or pattern[::-1] in password:
                    return True

        return False

    def has_repeated_pattern(self, password: str) -> bool:

        length = len(password)

        for size in range(1, length // 2 + 1):

            if length % size != 0:
                continue

            pattern = password[:size]

            if pattern * (length // size) == password:
                return True

        return False

    def analyze(self, password: str) -> PasswordStrengthResult:

        start = perf_counter()

        self.validate_password(password)

        length = len(password)

        uppercase = any(
            char in string.ascii_uppercase for char in password
        )

        lowercase = any(
            char in string.ascii_lowercase for char in password
        )

        digits = any(
            char in string.digits for char in password
        )

        special = any(
            char in string.punctuation for char in password
        )

        pool_size = (
            26 * uppercase
            + 26 * lowercase
            + 10 * digits
            + 32 * special
        )

        entropy = (
            length * math.log2(pool_size)
            if pool_size > 0 else 0.0
        )

        warnings = []
        suggestions = []

        score = min(100, int(entropy))

        if length < 12:

            score -= 20

            warnings.append("Password is too short.")
            suggestions.append(
                "Use at least 15 characters for a standalone password."
            )

        if re.search(r"(.)\1{2,}", password):

            score -= 15

            warnings.append("Repeated characters detected.")
            suggestions.append("Avoid repeated characters.")

        if self.has_repeated_pattern(password):

            score = min(score, 15)

            warnings.append(
                "Password consists entirely of a repeated pattern."
            )

            suggestions.append(
                "Avoid repeating the same character or substring."
            )

        if self.has_sequence(password):

            score -= 15

            warnings.append("Predictable sequence detected.")
            suggestions.append("Avoid predictable sequences.")

        if password.lower() in self.COMMON_PASSWORDS:

            score = min(score, 10)

            warnings.append("Common weak password detected.")
            suggestions.append("Choose a completely different password.")

        if pool_size == 0 or any(
            char not in (
                string.ascii_letters
                + string.digits
                + string.punctuation
            )
            for char in password
        ):
            warnings.append(
                "Entropy estimation does not fully support "
                "spaces or non-ASCII characters."
            )

        if sum((uppercase, lowercase, digits, special)) < 3:

            suggestions.append(
                "Consider a longer password or a more diverse character pool."
            )

        score = max(0, min(100, score))

        if score < 20:
            strength = "Very Weak"

        elif score < 40:
            strength = "Weak"

        elif score < 60:
            strength = "Moderate"

        elif score < 80:
            strength = "Strong"

        else:
            strength = "Very Strong"

        return PasswordStrengthResult(
            length=length,
            uppercase=uppercase,
            lowercase=lowercase,
            digits=digits,
            special=special,
            pool_size=pool_size,
            estimated_entropy=entropy,
            score=score,
            strength=strength,
            warnings=warnings,
            suggestions=suggestions,
            total_time=perf_counter() - start
        )