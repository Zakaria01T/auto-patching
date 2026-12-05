import subprocess


def tail_log(filename, lines):
    return subprocess.check_output(f"tail -n {lines} {filename}", shell=True)
