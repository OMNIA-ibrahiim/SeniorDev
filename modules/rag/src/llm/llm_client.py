from abc import ABC, abstractmethod


class LLMClient(ABC):
    """Every LLM backend (mock, Ollama, ...) exposes one method: prompt in, text out."""

    @abstractmethod
    def generate(self, prompt: str) -> str:
        ...

    def generate_text(self, prompt: str) -> str:
        """Free-form answer (no JSON mode). Backends without a JSON mode just use generate()."""
        return self.generate(prompt)
