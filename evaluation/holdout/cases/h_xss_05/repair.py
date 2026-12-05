def option_tag(value, label):
    import html
    return f"<option value='{html.escape(value)}'>{html.escape(label)}</option>"
