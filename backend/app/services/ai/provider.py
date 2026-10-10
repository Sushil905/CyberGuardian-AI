from dataclasses import dataclass
from typing import Protocol


@dataclass(frozen=True)
class ProviderResult:
    content: str
    provider: str
    model_id: str


class AIProvider(Protocol):
    def generate(self, system_prompt: str, user_prompt: str, output_schema: dict) -> ProviderResult:
        """Generate a bounded structured response from a configured model."""


class AIProviderUnavailable(RuntimeError):
    """The configured local AI provider or model cannot serve a request."""


class AIProviderTimeout(RuntimeError):
    """The configured AI provider exceeded the request timeout."""


class AIInvalidResponse(RuntimeError):
    """The provider returned malformed or unsupported analysis output."""
