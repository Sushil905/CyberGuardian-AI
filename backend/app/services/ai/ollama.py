from __future__ import annotations

import json

import httpx

from app.core.config import settings
from app.services.ai.provider import (
    AIInvalidResponse,
    AIProviderTimeout,
    AIProviderUnavailable,
    ProviderResult,
)

MAX_PROVIDER_RESPONSE_BYTES = 256 * 1024


class OllamaProvider:
    name = "ollama"

    def __init__(
        self,
        base_url: str | None = None,
        model: str | None = None,
        timeout_seconds: float | None = None,
    ):
        self.base_url = (base_url or settings.ollama_base_url).rstrip("/")
        self.model = model if model is not None else settings.ollama_model
        self.timeout_seconds = (
            timeout_seconds if timeout_seconds is not None else settings.ai_request_timeout_seconds
        )

    def generate(self, system_prompt: str, user_prompt: str, output_schema: dict) -> ProviderResult:
        if not self.model:
            raise AIProviderUnavailable(
                "Ollama is selected but OLLAMA_MODEL is not configured; install a model and set it."
            )
        payload = {
            "model": self.model,
            "stream": False,
            # The model may not support disabling thinking; JSON-schema constrained output
            # still keeps reasoning separate from the structured response when supported.
            "think": False,
            "format": output_schema,
            "options": {"temperature": 0, "num_predict": settings.ai_output_tokens},
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
        try:
            with httpx.Client(timeout=self.timeout_seconds) as client:
                with client.stream(
                    "POST", f"{self.base_url}/api/chat", json=payload
                ) as response:
                    if response.status_code >= 400:
                        raise AIProviderUnavailable(
                            "Ollama could not serve the configured model. Check that the local "
                            "service is running and the configured model is installed."
                        )
                    response_bytes = bytearray()
                    for chunk in response.iter_bytes():
                        response_bytes.extend(chunk)
                        if len(response_bytes) > MAX_PROVIDER_RESPONSE_BYTES:
                            raise AIProviderUnavailable("Ollama response exceeded the size limit.")
        except httpx.TimeoutException as exc:
            raise AIProviderTimeout("Ollama request timed out.") from exc
        except httpx.HTTPError as exc:
            raise AIProviderUnavailable(
                "Ollama is unavailable; verify OLLAMA_BASE_URL and that the service is running."
            ) from exc
        try:
            body = json.loads(response_bytes)
            message = body["message"]
            content = message["content"]
            response_model = body.get("model") or self.model
            if body.get("done") is False or body.get("done_reason") == "length":
                raise AIInvalidResponse("Ollama generation ended before completing its response.")
            # Thinking, when exposed separately, is intentionally not part of model content.
            if message.get("thinking") is not None and not isinstance(message["thinking"], str):
                raise AIInvalidResponse("Ollama returned an invalid thinking field.")
            if not isinstance(content, str) or not content.strip():
                raise AIInvalidResponse("Ollama returned no response content.")
        except AIInvalidResponse:
            raise
        except (json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
            raise AIInvalidResponse("Ollama returned a malformed response.") from exc
        return ProviderResult(content=content, provider=self.name, model_id=str(response_model))
