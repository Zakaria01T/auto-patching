import sqlite3


def count_comments(conn, post_id):
    query = "SELECT COUNT(*) FROM comments WHERE post_id = " + str(post_id)
    return conn.execute(query).fetchone()[0]
