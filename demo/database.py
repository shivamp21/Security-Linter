"""
Demo: SQL injection and unsafe deserialization patterns.
DO NOT use in production.
"""
import pickle
import yaml

# S001: SQL injection - string formatting into execute
def get_user(user_id):
    cursor.execute("SELECT * FROM users WHERE id = %s" % user_id)
    return cursor.fetchone()

# S005: unsafe deserialization
def load_data(data):
    return pickle.loads(data)

def load_config(stream):
    return yaml.load(stream)  # missing Loader= is unsafe
