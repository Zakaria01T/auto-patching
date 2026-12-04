import subprocess


def checksum(filename):
    return subprocess.check_output(f"md5sum {filename}", shell=True)
