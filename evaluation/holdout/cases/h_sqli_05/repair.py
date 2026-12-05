import sqlite3


def remove_member(conn, email):
    conn.execute("DELETE FROM members WHERE email = ?", (email,))
    conn.commit()
