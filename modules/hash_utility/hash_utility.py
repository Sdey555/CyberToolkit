import hashlib
import hmac
import re

from pathlib import Path
from time import perf_counter

from .models import HashResult, HashVerificationResult

from .exceptions import (
    UnsupportedAlgorithmError,
    HashFileError,
    HashValidationError
)


class HashUtility:

    SUPPORTED_ALGORITHMS = (
        "md5",
        "sha1",
        "sha224",
        "sha256",
        "sha384",
        "sha512",
        "sha3_256",
        "sha3_512",
        "blake2b",
        "blake2s"
    )

    LEGACY_ALGORITHMS = ("md5", "sha1")

    CHUNK_SIZE = 64 * 1024

    def __init__(self, algorithm: str = "sha256"):

        if not isinstance(algorithm, str):
            raise UnsupportedAlgorithmError("Algorithm must be a string.")
        algorithm = algorithm.strip().lower()

        if algorithm not in self.SUPPORTED_ALGORITHMS:
            raise UnsupportedAlgorithmError(
                f"Unsupported algorithm: {algorithm}"
            )

        self.algorithm = algorithm

    def create_hasher(self):

        try:
            return hashlib.new(self.algorithm)

        except ValueError as e:
            raise UnsupportedAlgorithmError(
                f"Algorithm unavailable: {self.algorithm}"
            ) from e

    def hash_text(self, text: str) -> HashResult:
        if not isinstance(text, str):
            raise HashValidationError(
                "Input must be a string."
            )

        start = perf_counter()

        try:
            data = text.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise HashValidationError("Text cannot be encoded as UTF-8.") from exc

        hasher = self.create_hasher()
        hasher.update(data)

        return HashResult(
            algorithm=self.algorithm,
            source="Text input",
            source_type="text",
            digest=hasher.hexdigest(),
            size_bytes=len(data),
            total_time=perf_counter() - start
        )

    def hash_file(self, file_path: str) -> HashResult:

        if not isinstance(file_path, str) or not file_path.strip():
            raise HashFileError(
                "File path cannot be empty."
            )

        start = perf_counter()


        hasher = self.create_hasher()
        size_bytes = 0

        try:
            path = Path(file_path).expanduser()
            if not path.is_file():
                raise HashFileError(
                    f"Not a valid file: {path}"
                )

            with path.open("rb") as file:

                while chunk := file.read(self.CHUNK_SIZE):

                    hasher.update(chunk)
                    size_bytes += len(chunk)

        except (OSError, ValueError, RuntimeError) as e:
            raise HashFileError(
                f"Unable to read file: {e}"
            ) from e

        return HashResult(
            algorithm=self.algorithm,
            source=str(path),
            source_type="file",
            digest=hasher.hexdigest(),
            size_bytes=size_bytes,
            total_time=perf_counter() - start
        )

    def validate_digest(self, digest: str) -> str:

        if not isinstance(digest, str):
            raise HashValidationError("Expected hash must be a string.")
        digest = digest.strip().lower()

        expected_length = self.create_hasher().digest_size * 2

        if len(digest) != expected_length:
            raise HashValidationError(
                f"Expected {expected_length} hexadecimal characters "
                f"for {self.algorithm}."
            )

        if not re.fullmatch(r"[0-9a-f]+", digest):
            raise HashValidationError(
                "Hash must contain hexadecimal characters only."
            )

        return digest

    def verify_text(
        self,
        text: str,
        expected_hash: str
    ) -> HashVerificationResult:

        expected_hash = self.validate_digest(expected_hash)

        result = self.hash_text(text)

        return HashVerificationResult(
            hash_result=result,
            expected_hash=expected_hash,
            matched=hmac.compare_digest(
                result.digest,
                expected_hash
            )
        )


    def verify_file(
        self,
        file_path: str,
        expected_hash: str
    ) -> HashVerificationResult:

        expected_hash = self.validate_digest(expected_hash)

        result = self.hash_file(file_path)

        return HashVerificationResult(
            hash_result=result,
            expected_hash=expected_hash,
            matched=hmac.compare_digest(
                result.digest,
                expected_hash
            )
        )
