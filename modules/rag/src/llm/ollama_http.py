"""Ollama over its local HTTP API (no LangChain needed). Run `ollama pull qwen2.5-coder:3b` first."""
import os

import requests

from .llm_client import LLMClient


class OllamaHTTPClient(LLMClient):
    def __init__(self, model=None, host=None, json_mode=True, timeout=300, num_ctx=8192, max_new_tokens=1200):
        self.model = model or os.getenv("OLLAMA_MODEL", "qwen2.5-coder:3b")
        self.host = (host or os.getenv("OLLAMA_HOST", "http://localhost:11434")).rstrip("/")
        self.json_mode, self.timeout, self.num_ctx, self.max_new_tokens = json_mode, timeout, num_ctx, max_new_tokens

    def generate(self, prompt: str) -> str:
        return self._call(prompt, self.json_mode)

    def generate_text(self, prompt: str) -> str:
        """No JSON mode: the fix generator asks for a small JSON object plus a ```java block, and a small model
        escapes quotes badly when Java is embedded in a JSON string (it ends the string early, cutting the method)."""
        return self._call(prompt, False)

    def _call(self, prompt: str, json_mode: bool) -> str:
        body = {"model": self.model, "prompt": prompt, "stream": False,
                "options": {"temperature": 0, "num_ctx": self.num_ctx}}
        if json_mode:
            body["format"] = "json"
        else:   # nothing ends a free-text answer except the model: cap it (a fixed method is a few hundred tokens)
            body["options"]["num_predict"] = self.max_new_tokens
        r = requests.post(f"{self.host}/api/generate", json=body, timeout=self.timeout)
        r.raise_for_status()
        return r.json()["response"]
