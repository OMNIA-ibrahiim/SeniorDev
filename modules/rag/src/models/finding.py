from dataclasses import dataclass
from typing import Optional

@dataclass
class Finding:
    finding_id: str
    finding_type: str            # e.g. "sql_injection", "time_complexity"
    file_path: str
    method_name: str
    line_number: int
    description: str
    code_snippet: str
    source: str = "security"     # "security" | "performance"
    cwe_id: Optional[str] = None # e.g. "CWE-89" if the scanner provides it