"""Plugin contract."""
from __future__ import annotations

from abc import ABC, abstractmethod

from turboflash.core.models import DeviceSummary, OperationContext, OperationResult, OperationSpec
from turboflash.core.settings import Settings


class Plugin(ABC):
    id: str = ""
    name: str = ""
    description: str = ""

    def __init__(self, settings: Settings):
        self.settings = settings

    @abstractmethod
    def detect(self) -> list[DeviceSummary]:
        """Return detected devices/modes. Should not raise on missing tools/devices."""

    @abstractmethod
    def operations(self) -> list[OperationSpec]:
        """Return the operations exposed by this plugin."""

    @abstractmethod
    def run(self, op_id: str, ctx: OperationContext) -> OperationResult:
        """Execute one operation."""

    def spec(self, op_id: str) -> OperationSpec | None:
        for spec in self.operations():
            if spec.id == op_id:
                return spec
        return None
