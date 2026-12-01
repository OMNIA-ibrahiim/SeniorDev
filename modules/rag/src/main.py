from langchain_ollama import ChatOllama
from src.llm.llm_client import LLMClient


class OllamaClient(LLMClient):

    def __init__(self, model="qwen2.5-coder:3b"):
        self.llm = ChatOllama(
            model=model,
            temperature=0
        )

    def generate(self, prompt: str) -> str:
        response = self.llm.invoke(prompt)
        return response.content
