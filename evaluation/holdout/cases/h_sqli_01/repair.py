import sqlite3


def find_ticket(conn, code):
    query = "SELECT id, title FROM tickets WHERE code = ?"
    return conn.execute(query, (code,)).fetchall()
