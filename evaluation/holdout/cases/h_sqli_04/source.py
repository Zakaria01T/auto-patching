import sqlite3


def add_tag(conn, name):
    query = "INSERT INTO tags (name) VALUES ('" + name + "')"
    conn.execute(query)
    conn.commit()
