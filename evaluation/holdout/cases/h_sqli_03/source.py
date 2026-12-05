import sqlite3


def set_status(conn, order_id, status):
    conn.execute(f"UPDATE orders SET status = '{status}' WHERE id = {order_id}")
    conn.commit()
