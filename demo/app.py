"""
Demo Flask-like app with intentional vulnerabilities for SecScanner demo.
DO NOT use this code in production.
"""
import os
import subprocess

# S003 / SECRET: hard-coded API key (Critical) - fake placeholder for demo only
API_KEY = "DEMO_PLACEHOLDER_USE_ENV_VAR_IN_PRODUCTION_12345"

# S007: route without auth decorator
def index():
    return "Hello"

# S008: admin route without auth decorator
def admin_dashboard():
    return "Admin panel"

# S009: client-supplied role used without server-side check
def set_role():
    role = request.args.get("role")  # noqa: F821
    return f"Role set to {role}"

# S010: SSRF - user-controlled URL
def fetch_url():
    url = request.args.get("url")  # noqa: F821
    return requests.get(url).text  # noqa: F821

# S011: debug enabled in production
if __name__ == "__main__":
    app.run(debug=True)  # noqa: F821
