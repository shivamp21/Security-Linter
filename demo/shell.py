"""
Demo: shell command injection pattern.
DO NOT use in production.
"""
import subprocess
import os

# S002: shell injection - user input with shell=True and string formatting
def run_command(cmd_from_user):
    subprocess.run("%s" % cmd_from_user, shell=True)

def run_ping(host_from_user):
    os.system("ping -c 1 " + host_from_user)
