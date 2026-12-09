"""Provider-agnostic LLM layer.

    settings = LLMSettings.from_env()        # AI_PROVIDER, AI_BASE_URL, AI_API_KEY, AI_MODEL, ...
    provider = build_provider(settings)      # OpenAI-compatible, Anthropic, scripted, or a registered adapter
    result, response = await provider.generate_structured(messages, FindingAnalysis, task="audit")

The agent imports only this package. See docs/llm-providers.md.
"""

from breachzero.llm.base import LLMProvider, UsageLedger, extract_json, inline_schema
from breachzero.llm.config import TASKS, LLMSettings
from breachzero.llm.errors import (AuthenticationError, ConfigurationError, ContextLengthError, LLMError,
                                   LLMTimeoutError, MalformedResponseError, ModelNotFoundError,
                                   ProviderUnavailableError, RateLimitError, RefusalError, ToolCallParseError,
                                   UnsupportedCapabilityError)
from breachzero.llm.factory import build_provider, register_adapter
from breachzero.llm.types import (Capabilities, CompletionRequest, LLMCallRecord, LLMResponse, Message, StreamChunk,
                                  ToolCall, ToolSpec, Usage)

__all__ = [
    "TASKS", "AuthenticationError", "Capabilities", "CompletionRequest", "ConfigurationError",
    "ContextLengthError", "LLMCallRecord", "LLMError", "LLMProvider", "LLMResponse", "LLMSettings",
    "LLMTimeoutError", "MalformedResponseError", "Message", "ModelNotFoundError", "ProviderUnavailableError",
    "RateLimitError", "RefusalError", "StreamChunk", "ToolCall", "ToolCallParseError", "ToolSpec",
    "UnsupportedCapabilityError", "Usage", "UsageLedger", "build_provider", "extract_json", "inline_schema",
    "register_adapter",
]
