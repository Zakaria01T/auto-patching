import sqlite3


def add_tag(conn, name):
    conn.execute("INSERT INTO tags (name) VALUES (?)", (name,))
    conn.commit()
