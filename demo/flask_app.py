"""
Demo: Flask app with routes for S007 (missing auth) and S008 (admin without auth).
DO NOT use in production.
"""
from flask import Flask, request
import requests

app = Flask(__name__)

@app.route("/")
def index():
    return "Hello"

@app.route("/admin/dashboard")
def admin_dashboard():
    return "Admin"

@app.route("/manage/users")
def manage_users():
    return "User list"

@app.route("/payment/charge")
def payment_charge():
    amount = request.args.get("amount")
    return f"Charged {amount}"
