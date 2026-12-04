import sqlite3


def find_ticket(conn, code):
    query = f"SELECT id, title FROM tickets WHERE code = '{code}'"
    return conn.execute(query).fetchall()
