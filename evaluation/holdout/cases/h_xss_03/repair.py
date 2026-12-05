def table_row(name, role):
    import html
    return f"<tr><td>{html.escape(name)}</td><td>{html.escape(role)}</td></tr>"
