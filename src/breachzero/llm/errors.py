"""Provider-neutral LLM errors.

Every adapter maps its own failures onto these classes, so the agent never branches on a
provider's status codes. `retryable` drives the retry loop in `LLMProvider`; nothing else is
retried.
"""

from __future__ import annotations


class LLMError(Exception):
    code = "llm_error"
    retryable = False

    def __init__(self, message: str, *, provider: str = "", model: str = "", status: int | None = None,
                 retry_after: float | None = None):
        super().__init__(message)
        self.message = message
        self.provider, self.model, self.status, self.retry_after = provider, model, status, retry_after

    def to_dict(self) -> dict:
        return {"code": self.code, "message": self.message, "provider": self.provider, "model": self.model,
                "status": self.status, "retryable": self.retryable}


class ConfigurationError(LLMError):
    """The operator's AI_* settings cannot produce a working provider."""
    code = "configuration"


class AuthenticationError(LLMError):
    """Missing, invalid or unauthorised credentials (401/403)."""
    code = "authentication"


class ModelNotFoundError(LLMError):
    """The provider does not serve the configured model."""
    code = "unsupported_model"


class RateLimitError(LLMError):
    code = "rate_limit"
    retryable = True


class ContextLengthError(LLMError):
    """The request does not fit the model's context window. Retrying the same request cannot help."""
    code = "context_length"


class LLMTimeoutError(LLMError):
    code = "timeout"
    retryable = True


class ProviderUnavailableError(LLMError):
    """Outage, overload or network failure (5xx, connection errors)."""
    code = "provider_unavailable"
    retryable = True


class MalformedResponseError(LLMError):
    """The provider answered, but not with something this client can use."""
    code = "malformed_response"


class ToolCallParseError(MalformedResponseError):
    """A tool call arrived with arguments that are not a JSON object."""
    code = "tool_call_parse"


class UnsupportedCapabilityError(LLMError):
    """The configured provider/model cannot do what was asked, and no fallback was allowed."""
    code = "unsupported_capability"

    def __init__(self, capability: str, message: str | None = None, **kw):
        super().__init__(message or f"the configured provider does not support {capability}", **kw)
        self.capability = capability


class RefusalError(LLMError):
    """The model declined the request (safety refusal). Never retried, never worked around."""
    code = "refusal"
