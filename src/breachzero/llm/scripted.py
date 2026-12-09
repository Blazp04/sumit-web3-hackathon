"""In-process stand-in for a model: answers come from a playbook function, not from a network.

Used by the test suite and for demonstrations on a machine without provider credentials. Only
the model's decisions are scripted. Everything the agent does with them is real: tools validate
their input, scenarios are encoded and executed by `bzprove`, patches are compiled and tested.

Results produced through this provider are labelled `scripted` wherever a model name is shown,
so a scripted run can never be mistaken for a model's analysis.
"""

from __future__ import annotations

from collections.abc import AsyncIterator, Callable

from breachzero.llm.base import LLMProvider, UsageLedger
from breachzero.llm.config import LLMSettings
from breachzero.llm.errors import ConfigurationError
from breachzero.llm.types import Capabilities, CompletionRequest, LLMResponse, StreamChunk, Usage

LABEL = "scripted-playbook"
Playbook = Callable[[CompletionRequest], LLMResponse]


class ScriptedProvider(LLMProvider):
    name = "scripted"
    external = False  # nothing leaves the process

    def __init__(self, settings: LLMSettings | None = None, ledger: UsageLedger | None = None,
                 playbook: Playbook | None = None, capabilities: Capabilities | None = None):
        self._playbook = playbook
        self._caps = capabilities or Capabilities(tool_calling=True, streaming=True, structured_output=True,
                                                  json_schema=True, sampling_params=True)
        settings = settings or LLMSettings(provider="scripted")
        if not settings.model:
            settings = settings.model_copy(update={"model": LABEL})
        super().__init__(settings, ledger)
        self.requests: list[CompletionRequest] = []  # what the agent sent, for tests

    def _declare_capabilities(self) -> Capabilities:
        return self._caps

    async def _complete(self, req: CompletionRequest) -> LLMResponse:
        if self._playbook is None:
            raise ConfigurationError("the scripted provider has no playbook", provider=self.name)
        self.requests.append(req)
        res = self._playbook(req)
        res.provider, res.model = self.name, res.model or req.model
        if not res.usage.total_tokens:  # rough sizes, so the ledger is not all zeros
            res.usage = Usage(input_tokens=sum(len(m.content) for m in req.messages) // 4,
                              output_tokens=len(res.text) // 4)
        res.cost_usd = 0.0
        return res

    async def _stream(self, req: CompletionRequest) -> AsyncIterator[StreamChunk]:
        res = await self._complete(req)
        for i in range(0, len(res.text), 80):
            yield StreamChunk(text=res.text[i:i + 80])
        yield StreamChunk(response=res)
