import sqlite3


def remove_member(conn, email):
    conn.execute(f"DELETE FROM members WHERE email = '{email}'")
    conn.commit()
