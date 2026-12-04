import subprocess


def sorted_lines(filename):
    return subprocess.run(["sort", "--", filename], capture_output=True).stdout
