"""Run the current standalone integration tests with one command."""
import os
import subprocess
import sys


ROOT = os.path.dirname(os.path.abspath(__file__))
TESTS = ("test_auth.py", "test_calls.py", "test_framing.py", "test_websocket.py")


def main():
    for test in TESTS:
        print(f"\n== {test} ==", flush=True)
        subprocess.run([sys.executable, os.path.join(ROOT, test)], cwd=ROOT, check=True)


if __name__ == "__main__":
    main()
