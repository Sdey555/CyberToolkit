from dataclasses import dataclass, field


@dataclass(frozen=True)
class PasswordConfig:
    length: int = 16
    count: int = 1
    uppercase: bool = True
    lowercase: bool = True
    digits: bool = True
    special: bool = True
    exclude_ambiguous: bool = False


@dataclass
class PasswordGenerationResult:
    passwords: list[str] = field(repr=False)
    length: int
    count: int
    pool_size: int
    total_time: float

@dataclass
class PasswordStrengthResult:
    length: int
    uppercase: bool
    lowercase: bool
    digits: bool
    special: bool
    pool_size: int
    estimated_entropy: float
    score: int
    strength: str
    warnings: list[str]
    suggestions: list[str]
    total_time: float