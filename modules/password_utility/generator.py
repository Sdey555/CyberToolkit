import secrets
import string

from time import perf_counter

from .models import PasswordConfig, PasswordGenerationResult
from .exceptions import PasswordGenerationError


class PasswordGenerator:

    AMBIGUOUS_CHARACTERS = "O0Il1"
    MIN_LENGTH = 4
    MAX_LENGTH = 1024
    MAX_COUNT = 100

    def __init__(self, config: PasswordConfig | None = None):

        self.config = config if config is not None else PasswordConfig()

        self.validate_config()

        self.character_groups = self.build_character_groups()
        self.character_pool = "".join(self.character_groups)

    def validate_config(self):

        config = self.config

        if type(config.length) is not int:
            raise PasswordGenerationError(
                "Password length must be an integer."
            )

        if type(config.count) is not int:
            raise PasswordGenerationError(
                "Password count must be an integer."
            )

        if not self.MIN_LENGTH <= config.length <= self.MAX_LENGTH:
            raise PasswordGenerationError(
                f"Password length must be "
                f"{self.MIN_LENGTH}-{self.MAX_LENGTH}."
            )

        if not 1 <= config.count <= self.MAX_COUNT:
            raise PasswordGenerationError(
                f"Password count must be 1-{self.MAX_COUNT}."
            )

        categories = (
            config.uppercase,
            config.lowercase,
            config.digits,
            config.special
        )

        if not all(isinstance(value, bool) for value in categories):
            raise PasswordGenerationError(
                "Character category options must be boolean."
            )

        if not isinstance(config.exclude_ambiguous, bool):
            raise PasswordGenerationError(
                "Ambiguous character option must be boolean."
            )

        if not any(categories):
            raise PasswordGenerationError(
                "Select at least one character category."
            )

        if config.length < sum(categories):
            raise PasswordGenerationError(
                "Password length is too short for selected categories."
            )

    def build_character_groups(self) -> list[str]:

        groups = []

        if self.config.uppercase:
            groups.append(string.ascii_uppercase)

        if self.config.lowercase:
            groups.append(string.ascii_lowercase)

        if self.config.digits:
            groups.append(string.digits)

        if self.config.special:
            groups.append(string.punctuation)

        if self.config.exclude_ambiguous:

            groups = [
                "".join(
                    char for char in group
                    if char not in self.AMBIGUOUS_CHARACTERS
                )
                for group in groups
            ]

        return groups

    def generate_single(self) -> str:

        while True:

            password = "".join(
                secrets.choice(self.character_pool)
                for _ in range(self.config.length)
            )

            if all(
                any(char in group for char in password)
                for group in self.character_groups
            ):
                return password

    def generate(self) -> PasswordGenerationResult:

        start = perf_counter()

        passwords = [
            self.generate_single()
            for _ in range(self.config.count)
        ]

        return PasswordGenerationResult(
            passwords=passwords,
            length=self.config.length,
            count=self.config.count,
            pool_size=len(self.character_pool),
            total_time=perf_counter() - start
        )