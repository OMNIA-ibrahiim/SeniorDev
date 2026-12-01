
from collections import deque


class MockLLMClient:
    def __init__(self, responses=None):
        self.responses = deque(responses or [])
        self.prompts = []

    def generate(self, prompt: str) -> str:
        self.prompts.append(prompt)

        if not self.responses:
            raise RuntimeError(
                "MockLLMClient has no more responses."
            )

        return self.responses.popleft()

    def add_response(self, response: str):
        self.responses.append(response)

    @property
    def calls_count(self):
        return len(self.prompts)
