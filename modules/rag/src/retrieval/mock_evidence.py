"""Hand-written Finding + Evidence for developing the agent without DB or repo index."""
from ..models.finding import Finding
from ..models.evidence import Evidence


def mock_finding() -> Finding:
    return Finding(
        finding_id="F1", finding_type="sql_injection", source="security",
        file_path="src/dao/UserDao.java", method_name="findUser", line_number=42,
        description="User input is concatenated into an SQL query.",
        code_snippet='stmt.executeQuery("SELECT * FROM users WHERE name=\'" + name + "\'");',
        cwe_id="CWE-89",
    )


def mock_evidence() -> list:
    return [
        Evidence("CWE-89#description", "knowledge",
                 "SQL injection occurs when untrusted input is used to build an SQL command without neutralization.",
                 relevance_score=1.0),
        Evidence("CWE-89#mitigation_1", "knowledge",
                 "Use parameterized queries or prepared statements so input is never parsed as SQL.",
                 relevance_score=0.9),
        Evidence("code:UserDao.java:30-50", "code",
                 'public User findUser(String name) {\n  Statement stmt = conn.createStatement();\n'
                 '  ResultSet rs = stmt.executeQuery("SELECT * FROM users WHERE name=\'" + name + "\'");\n  ...\n}',
                 file_path="src/dao/UserDao.java", line_start=30, line_end=50, relevance_score=0.95),
        Evidence("graph:caller:UserController.login", "graph",
                 "UserController.login(request) calls UserDao.findUser(request.getParameter(\"name\")) "
                 "with no validation or escaping.",
                 file_path="src/web/UserController.java", line_start=18, line_end=22, relevance_score=0.85),
    ]
