import unittest
import string

from modules.password_utility.generator import PasswordGenerator
from modules.password_utility.strength_analyzer import (
    PasswordStrengthAnalyzer
)
from modules.password_utility.models import PasswordConfig
from modules.password_utility.exceptions import (
    PasswordGenerationError,
    PasswordValidationError
)


class TestPasswordGenerator(unittest.TestCase):

    def test_default_generation(self):
        result = PasswordGenerator().generate()

        self.assertEqual(len(result.passwords), 1)
        self.assertEqual(len(result.passwords[0]), 16)

    def test_multiple_passwords(self):
        config = PasswordConfig(length=20, count=5)
        result = PasswordGenerator(config).generate()

        self.assertEqual(len(result.passwords), 5)

        for password in result.passwords:
            self.assertEqual(len(password), 20)

    def test_character_categories(self):
        result = PasswordGenerator().generate()
        password = result.passwords[0]

        for group in (
            string.ascii_uppercase,
            string.ascii_lowercase,
            string.digits,
            string.punctuation
        ):
            self.assertTrue(
                any(char in group for char in password)
            )

    def test_ambiguous_exclusion(self):
        config = PasswordConfig(
            length=32,
            count=10,
            exclude_ambiguous=True
        )

        result = PasswordGenerator(config).generate()

        for password in result.passwords:
            self.assertFalse(
                any(char in "O0Il1" for char in password)
            )

    def test_digits_only(self):
        config = PasswordConfig(
            uppercase=False,
            lowercase=False,
            digits=True,
            special=False
        )

        result = PasswordGenerator(config).generate()

        self.assertTrue(result.passwords[0].isdigit())

    def test_invalid_length(self):
        with self.assertRaises(PasswordGenerationError):
            PasswordGenerator(PasswordConfig(length=0))

    def test_invalid_count(self):
        with self.assertRaises(PasswordGenerationError):
            PasswordGenerator(PasswordConfig(count=101))

    def test_no_categories(self):
        config = PasswordConfig(
            uppercase=False,
            lowercase=False,
            digits=False,
            special=False
        )

        with self.assertRaises(PasswordGenerationError):
            PasswordGenerator(config)

    def test_hidden_representation(self):
        result = PasswordGenerator().generate()

        self.assertNotIn("passwords=", repr(result))


class TestPasswordStrengthAnalyzer(unittest.TestCase):

    def setUp(self):
        self.analyzer = PasswordStrengthAnalyzer()

    def test_common_password(self):
        result = self.analyzer.analyze("password123")
        self.assertEqual(result.strength, "Very Weak")

    def test_repeated_character(self):
        result = self.analyzer.analyze("a" * 16)
        self.assertEqual(result.strength, "Very Weak")

    def test_repeated_pattern(self):
        result = self.analyzer.analyze("Ab@9" * 4)
        self.assertEqual(result.strength, "Very Weak")

    def test_predictable_sequence(self):
        self.assertTrue(
            self.analyzer.has_sequence("abc123")
        )

    def test_strong_password(self):
        result = self.analyzer.analyze("K9@mX7!pQ2#vR8$z")
        self.assertEqual(result.strength, "Very Strong")

    def test_empty_password(self):
        with self.assertRaises(PasswordValidationError):
            self.analyzer.analyze("")

    def test_excessive_length(self):
        with self.assertRaises(PasswordValidationError):
            self.analyzer.analyze("a" * 1025)


if __name__ == "__main__":
    unittest.main()