import subprocess


def count_matches(word, filename):
    return subprocess.check_output(f"grep -c {word} {filename}", shell=True)
