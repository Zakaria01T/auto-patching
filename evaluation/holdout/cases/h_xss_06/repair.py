def email_link(address):
    import html
    safe = html.escape(address)
    return f"<a href='mailto:{safe}'>{safe}</a>"
