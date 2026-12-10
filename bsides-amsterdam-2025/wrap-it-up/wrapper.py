import subprocess
import re

s = input()
if len(s) > 1000:
    raise ValueError("Input too long")
if not re.match(r'^[\w\s]+$', s):
    raise ValueError("Invalid characters in input")

subprocess.run(["./binary"], input=s.encode(), check=True)
