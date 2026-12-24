from dataclasses import dataclass


@dataclass
class HashResult:
    algorithm: str
    source: str
    source_type: str
    digest: str
    size_bytes: int
    total_time: float


@dataclass
class HashVerificationResult:
    hash_result: HashResult
    expected_hash: str
    matched: bool
