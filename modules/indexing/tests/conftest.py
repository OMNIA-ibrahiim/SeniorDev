"""Make `import repository_indexing` work without installing the package:
the code lives in modules/indexing/src/ (same layout as modules/rag)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
