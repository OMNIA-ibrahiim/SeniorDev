"""Ollama over its local HTTP API (no LangChain needed). Run `ollama pull qwen2.5-coder:3b` first."""
import os

import requests

from .llm_client import LLMClient


class OllamaHTTPClient(LLMClient):
    def __init__(self, model=None, host=None, json_mode=True, timeout=300, num_ctx=8192):
        self.model = model or os.getenv("OLLAMA_MODEL", "qwen2.5-coder:3b")
        self.host = (host or os.getenv("OLLAMA_HOST", "http://localhost:11434")).rstrip("/")
        self.json_mode, self.timeout, self.num_ctx = json_mode, timeout, num_ctx

    def generate(self, prompt: str) -> str:
        body = {"model": self.model, "prompt": prompt, "stream": False,
                "options": {"temperature": 0, "num_ctx": self.num_ctx}}
        if self.json_mode:
            body["format"] = "json"
        r = requests.post(f"{self.host}/api/generate", json=body, timeout=self.timeout)
        r.raise_for_status()
        return r.json()["response"]
