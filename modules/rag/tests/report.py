import sys
import time
import traceback

_lines = []


def show(label, value=""):
    _lines.append(f"      {label}: {value}")


def run_all(namespace, title):
    tests = [(n, f) for n, f in namespace.items() if n.startswith("test_") and callable(f)]
    print("=" * 72)
    print(title)
    print("=" * 72)
    failed = []
    started = time.time()
    for name, fn in tests:
        _lines.clear()
        error = None
        try:
            fn()
        except Exception:
            error = traceback.format_exc(limit=-2)
            failed.append(name)
        print(f"[{'FAIL' if error else 'PASS'}] {name}")
        for line in _lines:
            print(line)
        if error:
            print(error)
        print()
    print("-" * 72)
    print(f"{len(tests) - len(failed)}/{len(tests)} passed in {time.time() - started:.2f}s")
    if failed:
        print("FAILED: " + ", ".join(failed))
    sys.exit(1 if failed else 0)
