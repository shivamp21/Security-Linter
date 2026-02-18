"""
Demo: taint flow - untrusted source flows to dangerous sink.
DO NOT use in production.
"""
# TAINT finding: request data -> cursor.execute
def handle_request():
    user_id = request.args.get("id")
    cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))
