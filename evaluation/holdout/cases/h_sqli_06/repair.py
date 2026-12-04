import sqlite3


def search_city(conn, prefix):
    query = "SELECT name FROM cities WHERE name LIKE ? ORDER BY name"
    return conn.execute(query, (prefix + "%",)).fetchall()
