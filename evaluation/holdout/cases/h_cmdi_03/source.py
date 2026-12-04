import os


def copy_report(src, dst):
    return os.system(f"cp {src} {dst}")
