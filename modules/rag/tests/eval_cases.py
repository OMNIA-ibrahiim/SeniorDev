"""Shared retrieval queries for eval_models.py and eval_ablation.py.

(query, expected): expected is a cwe_id or source_ref prefix, or a tuple of acceptable ones.
EASY  = short keyword-style queries (the original smoke set).
HARD  = what the pipeline really sends (finding type + description + code), paraphrases that share
        few words with the knowledge text, and queries that sit between two weaknesses.
OFFTOPIC / NEAR_OFFTOPIC = nothing in the knowledge base should answer these; NEAR_ are on a related
        subject (other language, other security class, other kind of performance), the hard part of abstaining.
Hand-written: use the numbers as a regression check, not as a benchmark.
"""

EASY = [
    ("user input concatenated into a SQL query string", "CWE-89"),
    ("prepared statements parameterized queries to avoid injection", "CWE-89"),
    ("Statement.executeQuery with request parameter", "CWE-89"),
    ("untrusted data written to HTML response without escaping", "CWE-79"),
    ("reflected script in a web page output encoding", "CWE-79"),
    ("Runtime.exec with user supplied command string", "CWE-78"),
    ("ProcessBuilder shell command built from request input", "CWE-78"),
    ("file path built from user input with ../ sequences", "CWE-22"),
    ("new File(basePath + userInput) escapes the directory", "CWE-22"),
    ("nested loops comparing every pair quadratic", "PERF-"),
    ("string += inside a for loop", "PERF-03"),
    ("list.contains called repeatedly in a loop", "PERF-02"),
    ("SQL injection through string concatenation in a DAO method", "CWE-89"),
    ("directory traversal when serving a file chosen by the user", "CWE-22"),
    ("cross-site scripting in a greeting page", "CWE-79"),
    ("OS command injection in a ping tool", "CWE-78"),
    ("duplicate detection with two nested loops", "PERF-10"),
    ("building a long string with repeated concatenation", "PERF-03"),
]

HARD = [
    # finding-style: type + description + snippet, as KnowledgeRetriever builds them
    ("SQL Injection. The query is built with + from the name parameter and run with "
     "Statement.executeQuery: ResultSet rs = st.executeQuery(\"SELECT email FROM users WHERE name = '\" + name + \"'\");", "CWE-89"),
    ("Cross-Site Scripting. Request parameter name is written into the HTML returned to the browser: "
     "return \"<html><body><h1>Hello, \" + name + \"</h1></body></html>\";", "CWE-79"),
    ("OS Command Injection. The host value reaches Runtime.getRuntime().exec(\"ping -c 1 \" + host) "
     "so an attacker can append ; rm -rf", "CWE-78"),
    ("Path Traversal. new File(BASE_DIR + File.separator + fileName) with fileName from the URL, "
     "a value like ../../etc/passwd leaves the base directory", "CWE-22"),
    ("Performance: nested loops. for (A a : as) for (B b : bs) if (a.id == b.id) is O(n*m)", ("PERF-01", "PERF-10", "PERF-09")),
    ("Performance: String concatenation in loop. result += item inside a for loop copies the string every iteration", "PERF-03"),
    ("Performance: list.contains inside a for loop over 100000 ids makes the method quadratic", "PERF-02"),
    # paraphrases with little word overlap
    ("an attacker can make the database run commands the developer never wrote", "CWE-89"),
    ("values typed by the user change the meaning of the statement that is sent to the database", "CWE-89"),
    ("separate the data from the statement structure so quotes lose their special meaning", "CWE-89"),
    ("a visitor's input comes back inside the page and the browser executes it as a script", "CWE-79"),
    ("convert < and > in untrusted text so the browser shows them instead of interpreting them", "CWE-79"),
    ("the program hands a string typed by the user to the operating system to run", "CWE-78"),
    ("semicolons and pipes in a parameter let the caller start another program", "CWE-78"),
    ("a download endpoint lets the caller read files outside the folder meant for it", "CWE-22"),
    ("canonicalize the file name and verify it is still under the allowed directory", "CWE-22"),
    ("the same lookup is repeated for every element, so doubling the data quadruples the time", ("PERF-01", "PERF-02", "PERF-10")),
    ("copying a growing text on every pass of a loop gets slower and slower", "PERF-03"),
    ("a whole collection is sorted again on every iteration of a loop", "PERF-04"),
    ("deleting the first element of an ArrayList in a loop shifts all the others", "PERF-08"),
    # Java specifics and fixes
    ("how to bind a LIKE pattern with wildcards in a JDBC PreparedStatement", "CWE-89"),
    ("sorting column chosen by the user in ORDER BY cannot use a placeholder", "CWE-89"),
    ("use Path.normalize and startsWith to keep a file inside a base directory in Java", "CWE-22"),
    ("avoid sh -c and pass arguments as a list to ProcessBuilder", "CWE-78"),
    ("which encoder to use for HTML attribute versus JavaScript context output", "CWE-79"),
    ("HashMap lookup instead of scanning a list for each element", ("PERF-01", "PERF-02")),
    ("binary search on a sorted array instead of a linear scan", "PERF-05"),
    ("cache results of an expensive pure function so it is computed once per input", "PERF-06"),
    ("matrix multiplication with three nested loops cubic time", ("PERF-09", "PERF-01")),
    ("JDBC insert in a loop one row at a time, use batching", "PERF-13"),
    ("SimpleDateFormat created on every iteration", "PERF-15"),
    ("Pattern.compile called inside the loop body", "PERF-11"),
]

OFFTOPIC = [
    "how do I bake sourdough bread", "best hiking trails in the alps", "football match results yesterday",
    "recipe for chocolate cake", "history of the Roman empire", "guitar chords for beginners",
    "cheap flights to Tokyo in spring", "how many calories in a banana",
]

NEAR_OFFTOPIC = [
    "Python Django ORM filter by name", "CSS flexbox layout centering a div", "React useState hook example",
    "docker compose volume mount permissions", "git rebase versus merge", "training a neural network with PyTorch",
    "Java garbage collector tuning flags", "Spring Boot application properties profiles",
    "CSRF token validation in a web form", "password hashing with bcrypt salt", "TLS certificate expired error",
    "database index on a foreign key column for faster joins",
]


def is_hit(cwe_id, source_ref, expected):
    exps = (expected,) if isinstance(expected, str) else expected
    return any(cwe_id == e or source_ref.startswith(e) for e in exps)
