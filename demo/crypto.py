"""
Demo: weak cryptography patterns.
DO NOT use in production.
"""
import hashlib
import random

# S004: MD5 is weak
def hash_password(password):
    return hashlib.md5(password.encode()).hexdigest()

# S004: SHA1 is weak for security
def checksum(data):
    return hashlib.sha1(data).hexdigest()

# S004: random.random() not cryptographically secure
def generate_token():
    return str(random.random())
