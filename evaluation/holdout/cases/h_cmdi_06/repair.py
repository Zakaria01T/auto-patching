import subprocess


def count_matches(word, filename):
    return subprocess.check_output(["grep", "-c", "-e", word, "--", filename])
