import subprocess


def checksum(filename):
    return subprocess.check_output(["md5sum", "--", filename])
