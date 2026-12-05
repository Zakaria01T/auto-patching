import subprocess


def tail_log(filename, lines):
    return subprocess.check_output(["tail", "-n", str(int(lines)), "--", filename])
