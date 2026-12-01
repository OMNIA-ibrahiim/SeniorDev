
from src.llm.mock_llm_client import MockLLMClient


mock = MockLLMClient([
    '{"status": "supported"}',
    '{"status": "refuted"}'
])

response1 = mock.generate("Check this finding")
response2 = mock.generate("Check another finding")

print(response1)
print(response2)
print("Calls:", mock.calls_count)
