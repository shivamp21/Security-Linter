"""
Demo: Flask-style routes for framework-aware and design-smell checks.
DO NOT use in production.
"""
# Simulated Flask decorators so scanner sees route + auth patterns
def route(path): ...
def login_required(f): return f

@route("/")
def home():
    return "OK"

@route("/admin/settings")
def admin_settings():
    return "Settings"

@route("/payment/checkout")
def payment_checkout():
    return "Checkout"

@route("/upload")
def file_upload():
    return "Upload"
