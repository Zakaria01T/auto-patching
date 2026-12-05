import sqlite3


def count_comments(conn, post_id):
    query = "SELECT COUNT(*) FROM comments WHERE post_id = ?"
    return conn.execute(query, (post_id,)).fetchone()[0]
