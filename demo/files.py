"""
Demo: path traversal / unsafe file access.
DO NOT use in production.
"""

# S006: open() with user-controlled path
def read_file(filename_from_request):
    with open(filename_from_request) as f:
        return f.read()
