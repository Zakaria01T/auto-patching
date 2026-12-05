import os


def copy_report(src, dst):
    import subprocess
    return subprocess.run(["cp", "--", src, dst]).returncode
