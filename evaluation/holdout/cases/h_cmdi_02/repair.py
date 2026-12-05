import os


def make_folder(name):
    import subprocess
    return subprocess.run(["mkdir", "-p", "--", name]).returncode
