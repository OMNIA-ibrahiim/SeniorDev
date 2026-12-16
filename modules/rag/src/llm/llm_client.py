from abc import ABC, abstractmethod


class LLMClient(ABC):
    """Every LLM backend (mock, Ollama, ...) exposes one method: prompt in, text out."""

    @abstractmethod
    def generate(self, prompt: str) -> str:
        ...
