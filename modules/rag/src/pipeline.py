"""End-to-end fix pipeline (thin version, until the agent loop in src/agent/ is ready):

  finding -> retrieval (knowledge + code + graph) -> evidence gate (abstain if weak)
          -> LLM writes explanation + fixed method -> checks (JSON, citations, syntax, javac)
          -> one retry with the error as feedback -> RAG output contract (citations + unified diff)

Nothing here is "verified": the Sandbox runs the tests later. `compiles` only means javac accepted
the patched file inside a temporary copy of the repo.
"""
import difflib
import json
import re
import shutil
import subprocess
import tempfile
import textwrap
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional

from .agent.errors import FixRejected   # one exception type for the pipeline and the agent loop
from .config import MIN_KNOWLEDGE_SIMILARITY
from .contracts.result_out import to_contract
from .models.evidence import Evidence
from .models.finding import Finding
from .models.verdict import AgentResult, Verdict
from .retrieval.java_source import _PARSER

ABSTAIN_SIMILARITY = MIN_KNOWLEDGE_SIMILARITY   # one threshold for the pipeline and the agent loop (src/config.py)
MAX_KNOWLEDGE_IN_PROMPT = 4
MAX_CHARS_PER_ENTRY = 700


@dataclass
class Checks:
    best_similarity: float = 0.0
    attempts: int = 0
    json_ok: bool = False
    syntax_ok: bool = False
    compiles: Optional[bool] = None      # None = javac not available / not tried
    cited: List[str] = field(default_factory=list)
    dropped_citations: List[str] = field(default_factory=list)   # ids the model invented
    errors: List[str] = field(default_factory=list)
    llm_seconds: float = 0.0


# ---------- prompt ----------

PROMPT = """You are a Java security and performance engineer. Fix the problem described below.
Use ONLY the evidence given. Every evidence item has an id in [brackets].

## Finding
Type: {ftype}
Description: {desc}
Flagged lines: {lines} in {file}

## Method to fix (line numbers on the left are NOT part of the code)
{numbered}

## Evidence
{evidence}

## Your answer
Return one JSON object with exactly these keys:
  "explanation": 2-3 sentences: why the code is a problem and how the fix solves it,
  "evidence_ids": list of the evidence ids (from the brackets above) that support your explanation,
  "imports": list of fully qualified classes the fix needs that are not imported yet, e.g. ["java.util.HashSet"],
  "fixed_method": the complete fixed method `{method}`, same signature, valid Java, no line numbers, no markdown.
Keep the behaviour the same except for the fix. Do not add new methods unless the fix needs a small private helper.
"""

PROMPT_NO_EVIDENCE = PROMPT.replace("Use ONLY the evidence given. Every evidence item has an id in [brackets].\n", "") \
    .replace("## Evidence\n{evidence}\n\n", "")

RETRY = """

## Your previous answer was rejected
{error}
Return the corrected JSON object."""


def _numbered(code: str, start: int) -> str:
    return "\n".join(f"{start + i:4d} | {line}" for i, line in enumerate(code.splitlines()))


def _evidence_block(evidence: List[Evidence]) -> str:
    knowledge = [e for e in evidence if e.source == "knowledge"][:MAX_KNOWLEDGE_IN_PROMPT]
    graph = [e for e in evidence if e.source == "graph"]
    parts = [f"[{e.evidence_id}] {e.content[:MAX_CHARS_PER_ENTRY].strip()}" for e in knowledge]
    parts += [f"[{e.evidence_id}] {e.content.strip()}" for e in graph]
    return "\n\n".join(parts) or "(none)"


# ---------- checks ----------

def _parse_json(text: str) -> dict:
    text = text.strip()
    m = re.search(r"\{.*\}", text, re.S)          # tolerate ```json fences or chatter around it
    try:
        obj = json.loads(m.group(0) if m else text)
    except (json.JSONDecodeError, AttributeError) as e:
        raise FixRejected(f"The answer was not valid JSON ({e}).")
    fm = obj.get("fixed_method")
    if not isinstance(fm, str) or not fm.strip():
        raise FixRejected('"fixed_method" is missing or empty.')
    fm = re.sub(r"^```\w*\n|\n```\s*$", "", fm.strip())
    obj["fixed_method"] = fm
    obj["explanation"] = str(obj.get("explanation") or "").strip()
    obj["evidence_ids"] = [str(i).strip("[] ") for i in obj.get("evidence_ids") or []]
    obj["imports"] = [str(i).replace("import ", "").strip(" ;") for i in obj.get("imports") or []]
    return obj


def _check_syntax(fixed_method: str, method_name: str):
    tree = _PARSER.parse(f"class __X {{\n{fixed_method}\n}}".encode())
    if tree.root_node.has_error:
        raise FixRejected("fixed_method is not valid Java (parser error). Return the whole method, balanced braces.")
    names = []

    def walk(n):
        if n.type in ("method_declaration", "constructor_declaration"):
            names.append(n.child_by_field_name("name").text.decode())
        for c in n.children:
            walk(c)
    walk(tree.root_node)
    if method_name and method_name not in names:
        raise FixRejected(f"fixed_method must contain the method `{method_name}`, found {names or 'no method'}.")


def _reindent(code: str, indent: str) -> List[str]:
    lines = code.expandtabs(4).strip("\n").splitlines()
    if len(lines) > 1 and not lines[0].startswith(" "):
        # models often copy the method with the first line flush left and the rest still indented:
        # take the closing brace's indent as the method's own indent
        base = len(lines[-1]) - len(lines[-1].lstrip()) if lines[-1].strip().startswith("}") else 0
        lines = [lines[0]] + [l[min(base, len(l) - len(l.lstrip())):] for l in lines[1:]]
    else:
        lines = textwrap.dedent("\n".join(lines)).splitlines()
    return [(indent + l if l.strip() else "") + "\n" for l in lines]


# Common JDK classes a fix may use; added as imports automatically because small models forget them.
JDK_IMPORTS = {c.rsplit(".", 1)[1]: c for c in [
    "java.sql.PreparedStatement", "java.sql.Statement", "java.sql.ResultSet", "java.sql.SQLException",
    "java.util.HashSet", "java.util.Set", "java.util.HashMap", "java.util.Map", "java.util.List",
    "java.util.ArrayList", "java.util.Arrays", "java.util.Collections", "java.util.LinkedHashSet",
    "java.util.Objects", "java.util.regex.Pattern", "java.util.regex.Matcher",
    "java.util.stream.Collectors", "java.nio.file.Path", "java.nio.file.Paths", "java.nio.file.Files",
    "java.io.File", "java.io.IOException", "java.io.InputStream", "java.nio.charset.StandardCharsets",
    "java.net.URLEncoder"]}


def _needed_imports(fixed_method: str, file_text: str) -> List[str]:
    """JDK classes used in the fix whose simple name is not declared or imported in the file."""
    used = set(re.findall(r"\b([A-Z]\w+)\b", fixed_method))
    out = []
    for name in sorted(used & JDK_IMPORTS.keys()):
        fq = JDK_IMPORTS[name]
        pkg = fq.rsplit(".", 1)[0]
        if not re.search(rf"^import\s+({re.escape(fq)}|{re.escape(pkg)}\.\*)\s*;", file_text, re.M) \
                and not re.search(rf"\b(class|interface|enum)\s+{name}\b", file_text):
            out.append(fq)
    return out


def _apply(original: str, start: int, end: int, fixed_method: str, imports: List[str]) -> str:
    """Replace lines start..end (1-based, inclusive) with the fixed method and add missing imports."""
    old = original.splitlines(keepends=True)
    indent = re.match(r"\s*", old[start - 1]).group(0)
    new = old[:start - 1] + _reindent(fixed_method, indent) + old[end:]
    used = set(re.findall(r"\b[A-Z]\w+\b", fixed_method))
    imports = [i for i in imports if i.rsplit(".", 1)[-1] in used]   # drop imports the fix never uses
    imports = list(dict.fromkeys(imports + _needed_imports(fixed_method, original)))
    have = {l.strip() for l in new if l.startswith("import ")}
    add = [f"import {i};\n" for i in imports
           if re.fullmatch(r"[\w.]+", i) and f"import {i};" not in have
           and f"import {i.rsplit('.', 1)[0]}.*;" not in have and not i.startswith("java.lang.")]
    if add:
        last_import = max((n for n, l in enumerate(new) if l.startswith("import ")), default=None)
        if last_import is None:                       # no imports yet: after the package line
            last_import = next((n for n, l in enumerate(new) if l.startswith("package ")), -1)
            add = (["\n"] if last_import >= 0 else []) + add
        new = new[:last_import + 1] + add + new[last_import + 1:]
    return "".join(new)


def _javac(repo_root: Path, rel_file: str, new_text: str) -> Optional[str]:
    """Compile the repo with the patched file in a temp copy. Returns None if OK, else the error text."""
    if not shutil.which("javac"):
        return None
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp) / "repo"
        shutil.copytree(repo_root, work, ignore=shutil.ignore_patterns(".git", "target", "build"))
        (work / rel_file).write_text(new_text)
        files = [str(p) for p in work.rglob("*.java")]
        r = subprocess.run(["javac", "-nowarn", "-d", str(Path(tmp) / "out"), *files],
                           capture_output=True, text=True, timeout=120)
        if r.returncode == 0:
            return None
        return "\n".join(r.stderr.replace(str(work) + "/", "").splitlines()[:12])


# ---------- generation (one attempt) ----------

@dataclass
class Fix:
    """A fix that passed every check. Not verified: that is the Sandbox's job."""
    answer: dict            # the model's JSON: explanation, evidence_ids, imports, fixed_method
    original: str
    new_text: str
    code: Evidence          # the code evidence the fix replaces
    checks: Checks


class FixGenerator:
    """One attempt: prompt -> LLM -> JSON, syntax, no-op, citation and javac checks.
    Raises FixRejected with a message that is fed back to the model on the next attempt.
    FixPipeline calls generate_fix(); the agent loop (src/agent/agent.py) calls generate(state)."""

    def __init__(self, llm, repo_root: Optional[Path], use_evidence=True, compile_check=True):
        self.llm = llm
        self.repo = Path(repo_root) if repo_root else None
        self.use_evidence, self.compile_check = use_evidence, compile_check

    def generate(self, state) -> Fix:
        """Agent-loop interface: the state carries the finding, the evidence and earlier rejections."""
        chk = Checks(attempts=state.generation_attempts, best_similarity=state.best_similarity,
                     errors=list(state.errors))
        return self.generate_fix(state.finding, state.evidence, chk, state.errors[-1] if state.errors else None)

    def generate_fix(self, finding: Finding, evidence: List[Evidence], chk: Checks, prior_error: str = None) -> Fix:
        code = next((e for e in evidence if e.source == "code"), None)
        if code is None or not self.repo:
            raise FixRejected("source code of the flagged method is not available")
        original = (self.repo / finding.file_path).read_text(errors="replace")
        template = PROMPT if self.use_evidence else PROMPT_NO_EVIDENCE
        prompt = template.format(
            ftype=finding.finding_type, desc=finding.description, file=finding.file_path,
            lines=f"{finding.line_number}-{finding.line_end or finding.line_number}",
            numbered=_numbered(code.content, code.line_start), method=finding.method_name,
            evidence=_evidence_block(evidence))
        if prior_error:
            prompt += RETRY.format(error=prior_error)
        t0 = time.time()
        raw = self.llm.generate(prompt)
        chk.llm_seconds += round(time.time() - t0, 1)
        answer = _parse_json(raw)
        chk.json_ok = True
        _check_syntax(answer["fixed_method"], finding.method_name)
        chk.syntax_ok = True
        new_text = _apply(original, code.line_start, code.line_end, answer["fixed_method"], answer["imports"])
        if re.sub(r"\s+", "", new_text) == re.sub(r"\s+", "", original):
            raise FixRejected("fixed_method is identical to the original; it must fix the problem.")
        if self.use_evidence:
            known = {e.evidence_id for e in evidence}
            chk.cited = [i for i in answer["evidence_ids"] if i in known]
            chk.dropped_citations = [i for i in answer["evidence_ids"] if i not in known]
            if not chk.cited:
                raise FixRejected("evidence_ids must contain at least one id from the [brackets] above.")
        if self.compile_check:
            err = _javac(self.repo, finding.file_path, new_text)
            chk.compiles = err is None if shutil.which("javac") else None
            if err:
                raise FixRejected(f"The patched file does not compile:\n{err}")
        return Fix(answer, original, new_text, code, chk)


# ---------- contract output ----------

def confidence(chk: Checks, use_evidence=True) -> float:
    """Heuristic placeholder until the confidence estimator exists: evidence strength,
    times the share of real citations, lowered if a retry was needed."""
    n = len(chk.cited) + len(chk.dropped_citations)
    cite = len(chk.cited) / n if n else 1.0
    sim = min(1.0, chk.best_similarity) if use_evidence else 0.5
    return round(sim * cite * (1.0 if chk.attempts == 1 else 0.85), 2)


def abstain_contract(finding, repo, chk: Checks, evidence_ids: List[str], missing: List[str]) -> dict:
    result = AgentResult(finding.finding_id, Verdict("insufficient", "; ".join(missing),
                         missing_information=missing), 0.0, "", "")
    return {**to_contract(result, finding, repo), "checks": chk.__dict__, "evidence_ids": evidence_ids}


def fix_contract(finding, repo, fix: Fix, evidence_ids: List[str], use_evidence=True, extra_support=()) -> dict:
    chk = fix.checks
    patch = "".join(difflib.unified_diff(fix.original.splitlines(keepends=True), fix.new_text.splitlines(keepends=True),
                                         fromfile=f"a/{finding.file_path}", tofile=f"b/{finding.file_path}"))
    cited = list(dict.fromkeys([*(chk.cited if use_evidence else []), *extra_support, fix.code.evidence_id]))
    answer = fix.answer
    result = AgentResult(finding.finding_id,
                         Verdict("supported", answer["explanation"], supporting_evidence_ids=cited),
                         confidence(chk, use_evidence), answer["explanation"] or "Fix proposed.", answer["fixed_method"])
    out = to_contract(result, finding, repo, patch=patch)
    out["fixed_method"] = answer["fixed_method"]
    return {**out, "checks": chk.__dict__, "evidence_ids": evidence_ids}


# ---------- pipeline ----------

class FixPipeline:
    """Thin pipeline: retrieve -> evidence gate -> generate (retry once with the error) -> contract.
    The agent loop version of the same steps is src/agent/runner.py:AgentPipeline."""

    def __init__(self, llm, orchestrator, repo_root: Optional[Path], max_attempts=2,
                 abstain_similarity=ABSTAIN_SIMILARITY, use_evidence=True, compile_check=True):
        self.orch = orchestrator
        self.repo = Path(repo_root) if repo_root else None
        self.max_attempts, self.threshold = max_attempts, abstain_similarity
        self.use_evidence = use_evidence
        self.generator = FixGenerator(llm, self.repo, use_evidence, compile_check)

    def run(self, finding: Finding) -> dict:
        evidence = self.orch.retrieve(finding)
        ids = [e.evidence_id for e in evidence]
        chk = Checks()
        knowledge = [e for e in evidence if e.source == "knowledge"]
        code = next((e for e in evidence if e.source == "code"), None)
        chk.best_similarity = max((e.similarity or 0.0 for e in knowledge), default=0.0)

        # 1. evidence gate: abstain instead of guessing
        missing = []
        if self.use_evidence and chk.best_similarity < self.threshold:
            missing.append(f"no knowledge entry above similarity {self.threshold} (best {chk.best_similarity:.2f})")
        if code is None or not self.repo:
            missing.append("source code of the flagged method")
        if missing:
            return abstain_contract(finding, self.repo, chk, ids, missing)

        # 2. generate + check, with a retry that shows the model its error
        fix, error = None, None
        while fix is None and chk.attempts < self.max_attempts:
            chk.attempts += 1
            try:
                fix = self.generator.generate_fix(finding, evidence, chk, error)
            except FixRejected as e:
                error = str(e)
                chk.errors.append(" ".join(error.split())[:300])
        if fix is None:
            return abstain_contract(finding, self.repo, chk, ids, [f"model gave no acceptable fix: {chk.errors[-1]}"])

        # 3. contract
        return fix_contract(finding, self.repo, fix, ids, self.use_evidence)
