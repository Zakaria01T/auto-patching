import subprocess


def sorted_lines(filename):
    return subprocess.run("sort " + filename, shell=True, capture_output=True).stdout
