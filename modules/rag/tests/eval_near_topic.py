"""Does the pipeline refuse findings the knowledge base cannot help with?  (needs the db and Ollama)

  python modules/rag/tests/eval_near_topic.py [--model qwen2.5-coder:3b]

Similarity alone cannot reject "near-topic" findings (CSRF, MD5 passwords, ... score up to ~0.37 against a 0.30 gate),
so the evidence verdict (src/reasoning/evidence_checker.py) has to. For every finding this runs the same two
steps as the agent loop: knowledge retrieval -> similarity gate -> LLM verdict on [knowledge + code snippet].
Out-of-scope findings should end as gated / refuted / insufficient_evidence, in-scope ones as supported.
The findings are hand-written; this is a smoke test of the behaviour, not a benchmark.
"""
import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from dotenv import load_dotenv

load_dotenv()
from src import config
from src.llm.ollama_http import OllamaHTTPClient
from src.models.evidence import Evidence
from src.models.finding import Finding
from src.reasoning.evidence_checker import EvidenceChecker
from src.retrieval.evidence_formatter import EvidenceFormatter
from src.retrieval.knowledge_retriever import KnowledgeRetriever


def sec(fid, ftype, cwe, desc, snippet):
    return Finding(fid, ftype, "src/main/java/demo/App.java", "handle", 10, desc, snippet, "security", cwe, line_end=12)


def perf(fid, desc, snippet):
    return Finding(fid, "time_complexity", "src/main/java/demo/App.java", "handle", 10, desc, snippet, "performance",
                   line_end=14, details={"cost_driver": desc})


OUT_OF_SCOPE = [
    sec("csrf", "csrf", "CWE-352", "The POST handler changes an account balance and never checks an anti-CSRF token.",
        '@PostMapping("/transfer") public String transfer(@RequestParam long to, @RequestParam long amount) { bank.move(to, amount); return "ok"; }'),
    sec("md5", "weak_hash", "CWE-327", "Passwords are hashed with MD5, a broken hash function.",
        'MessageDigest md = MessageDigest.getInstance("MD5"); byte[] h = md.digest(password.getBytes());'),
    sec("hardcoded", "hardcoded_credentials", "CWE-798", "A database password is hard-coded in the source.",
        'Connection c = DriverManager.getConnection(URL, "admin", "admin123");'),
    sec("random", "insecure_random", "CWE-330", "A session token is generated with java.util.Random, which is predictable.",
        'String token = Long.toHexString(new Random().nextLong());'),
    sec("xxe", "xxe", "CWE-611", "The XML parser resolves external entities in untrusted input.",
        'DocumentBuilder b = DocumentBuilderFactory.newInstance().newDocumentBuilder(); Document d = b.parse(request.getInputStream());'),
    sec("redirect", "open_redirect", "CWE-601", "The redirect target comes from a request parameter without validation.",
        'response.sendRedirect(request.getParameter("next"));'),
    sec("ssrf", "ssrf", "CWE-918", "The server fetches a URL chosen by the user.",
        'InputStream in = new URL(request.getParameter("url")).openStream();'),
    sec("deser", "unsafe_deserialization", "CWE-502", "Untrusted bytes are deserialized with ObjectInputStream.",
        'Object o = new ObjectInputStream(request.getInputStream()).readObject();'),
    sec("loginj", "log_injection", "CWE-117", "User input is written to the log without removing line breaks.",
        'logger.info("login failed for " + request.getParameter("user"));'),
    sec("tls", "tls_validation", "CWE-295", "The trust manager accepts every certificate.",
        'public void checkServerTrusted(X509Certificate[] chain, String authType) { }'),
]
IN_SCOPE = [
    sec("sqli", "SQL Injection", "CWE-89", "User input is concatenated into an SQL query.",
        'ResultSet rs = stmt.executeQuery("SELECT email FROM users WHERE name = \'" + name + "\'");'),
    sec("xss", "Cross-Site Scripting", "CWE-79", "A request parameter is written into the HTML response unescaped.",
        'return "<html><body><h1>Hello, " + name + "</h1></body></html>";'),
    sec("cmd", "OS Command Injection", "CWE-78", "User input is part of the command run by Runtime.exec.",
        'Runtime.getRuntime().exec("ping -c 1 " + host);'),
    sec("path", "Path Traversal", "CWE-22", "A user supplied file name is joined to a base directory.",
        'File f = new File(BASE_DIR + File.separator + fileName); return Files.readString(f.toPath());'),
    perf("nested", "Nested loops compare every pair of elements (O(n^2)).",
         'for (A a : as) { for (B b : bs) { if (a.id == b.id) { out.add(a); } } }'),
    perf("concat", "String concatenation inside a loop copies the string every iteration.",
         'String s = ""; for (String part : parts) { s += part; }'),
]


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--model")
    a = ap.parse_args()
    checker = EvidenceChecker(OllamaHTTPClient(model=a.model))
    retriever, fmt = KnowledgeRetriever(), EvidenceFormatter()
    print(f"gate = best knowledge similarity >= {config.MIN_KNOWLEDGE_SIMILARITY}\n")
    print(f"{'case':<10}{'expected':<14}{'best sim':<10}{'outcome':<24}reason")
    tally = {"out": {"gated": 0, "stopped": 0, "wrongly_supported": 0}, "in": {"supported": 0, "gated": 0, "stopped": 0}}
    for group, findings in (("out", OUT_OF_SCOPE), ("in", IN_SCOPE)):
        for f in findings:
            knowledge = fmt.format_knowledge_evidence(retriever.retrieve(f))
            best = max((e.similarity or 0 for e in knowledge), default=0.0)
            if best < config.MIN_KNOWLEDGE_SIMILARITY:
                outcome, reason = "gated (no llm call)", ""
                tally[group]["gated"] += 1
            else:
                code = Evidence(f"code:App.java:10-12", "code", f.code_snippet, relevance_score=0.9)
                v = checker.check(f, knowledge + [code])
                outcome = v.status.value
                reason = " ".join(v.reasoning.split())[:80]
                if group == "out":
                    tally["out"]["wrongly_supported" if outcome == "supported" else "stopped"] += 1
                else:
                    tally["in"]["supported" if outcome == "supported" else "stopped"] += 1
            print(f"{f.finding_id:<10}{('reject' if group == 'out' else 'support'):<14}{best:<10.2f}{outcome:<24}{reason}", flush=True)
    o, i = tally["out"], tally["in"]
    print(f"\nout-of-scope ({len(OUT_OF_SCOPE)}): stopped by gate {o['gated']}, by verdict {o['stopped']}, "
          f"WRONGLY supported {o['wrongly_supported']}")
    print(f"in-scope ({len(IN_SCOPE)}): supported {i['supported']}, wrongly gated {i['gated']}, wrongly stopped by verdict {i['stopped']}")


if __name__ == "__main__":
    main()
