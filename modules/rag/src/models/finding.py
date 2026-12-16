from dataclasses import dataclass, field
from typing import Optional

@dataclass
class Finding:
    finding_id: str
    finding_type: str            # e.g. "sql_injection", "time_complexity"
    file_path: str
    method_name: str
    line_number: int             # first line of the flagged region
    description: str
    code_snippet: str
    source: str = "security"     # "security" | "performance"
    cwe_id: Optional[str] = None # e.g. "CWE-89" if the scanner provides it
    # added for the dry-run contracts (all optional, so existing code keeps working)
    line_end: Optional[int] = None
    severity: Optional[str] = None      # critical | high | medium | low
    run_id: Optional[str] = None
    details: dict = field(default_factory=dict)   # pillar-specific block + rule_id, reachability, ...
