def notice(text):
    import html
    return f"<div class='notice'><p>{html.escape(text)}</p></div>"
