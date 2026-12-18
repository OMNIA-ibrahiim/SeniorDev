# Label review rubric (FROZEN)

Frozen on 2026-12-14, before the review of the train and val vulnerable methods. Its sha256 is in `RUBRIC.sha256`; do not
edit this file. It writes down the rules used for the 180 test methods (`claude_review.csv`) so every reviewer applies the
same ones.

## What is judged
One method that our dataset labels **vulnerable** (class = its CWE), with:
- the CVE id, the NVD description and the NVD CWE,
- the label CWE of our data,
- the fix commit (its subject and its changed files),
- the method code before the fix (`>>` = lines the dataset marks as changed),
- the diff: the hunks of the fix commit inside this method; if there are none, the diff against the fixed version in our data.

The question: **does the fix commit's change to THIS method have to do with the vulnerability in the CVE?**

Judge only by reading the code, the diff and the description. Never use model predictions or scores. Never use regexes or
keyword counts as the verdict.

## The four verdicts (exactly one per method)
- **real_fix**: the change in this method fixes the vulnerability itself, at or right before the dangerous operation.
  Examples: a PreparedStatement or bound parameter in place of string concatenation; escaping or encoding of a value
  written to HTML, an attribute, JS or a URL; a path normalize/canonical check or a `..` / separator rejection before a
  file is created, read or extracted; a stricter engine flag (e.g. a script engine without Java access) where the method
  creates that engine.
- **real_elsewhere**: the change is part of the fix, but the dangerous line (sink) is in another method. Examples: input
  validation of a value that another method uses in the query or path; passing the container or context needed for a
  check that runs in another method; building the query text that another method executes; removing a "/" prefix so a new
  check in the callee applies; a helper renamed while an escaping variant is added and the callers switch to it.
- **unrelated**: the change to this method has nothing to do with the vulnerability = label noise. Examples: renames,
  formatting, whitespace, comments or TODOs, logging, generics, annotations (@Deprecated, @SuppressFBWarnings, ...),
  visibility (protected -> private), null checks, error wrapping, bug fixes of other logic, refactoring, moving code,
  rebinding to a renamed class, setters/getters/constructors of entity classes, a method that is not changed at all (the
  matched hunk belongs to a neighbour method).
- **unclear**: none of the above can be decided from the evidence. Use it sparingly.

## Conventions (apply them the same way every time)
1. **Judge this method's change, not the commit.** A big commit that fixes the CVE elsewhere still gives `unrelated` for a
   method whose own change is cosmetic.
2. **Neighbour hunks.** If the shown hunk changes only a different method (its header names the method, but the changed
   lines belong to the method next to it), and this method itself is unchanged: `unrelated`.
3. **Whole file deleted by the fix (no diff).** Judge from the method code: `real_fix` if the method itself executes the
   dangerous operation with attacker-influenced values (e.g. runs a query built with inlined values); `real_elsewhere` if it
   builds that value for another method; `unrelated` for constructors, setters, getters, delegates, entity code.
4. **Follow-up commits.** A later commit that only refactors code that is already safe (e.g. it already uses parameters):
   `unrelated`, even if its message names the security issue.
5. **Reverse direction.** A commit that removes a check (e.g. a revert, or moving a check away from this method): the method
   is `real_elsewhere` when the check moves to another place that is the actual fix; `unclear` when it is not clear which
   commit fixed the CVE.
6. **Rejected CVE.** If NVD lists the CVE as REJECTED: `unclear`, with `cwe_ok = unclear`.
7. **Defense-in-depth counts.** An extra check or escaping that clearly targets the CVE's attack (even if partial or
   redundant) is `real_fix` (in the sink method) or `real_elsewhere` (elsewhere).
8. **Only a depth limit, a resource limit or a call-signature change** without a security check in this method: `unrelated`,
   unless the CVE is about that very limit.
9. **When the diff is missing and the code shows no relation to the vulnerability**: `unrelated`; if the code could be the
   vulnerable spot but nothing shows the change: `unclear`.

## cwe_ok (one per method)
Compare the label CWE of our data with the NVD CWE and, above all, the NVD description:
- **yes**: the vulnerability is of the labelled type (CWE-89 SQL/JPQL/HQL injection; CWE-79 XSS, including HTML/JS/URL
  output escaping and redirect-parameter escaping; CWE-78 OS command execution, including code/template/script injection that
  NVD itself lists as leading to OS commands; CWE-22 path traversal, including zip-slip and file-path checks).
- **no**: the CVE is clearly another type (e.g. unsafe deserialization CWE-502, template/code injection that NVD lists as
  CWE-94/CWE-20 and not as command execution, denial of service / resource limits, missing permission only).
- **unclear**: rejected CVE, or the evidence does not allow a decision.

## Output (one row per method)
`sample_id, verdict, cwe_ok, reason`. The reason is one short sentence in English that says WHAT changed in this method.
