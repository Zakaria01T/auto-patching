def quote_block(author, text):
    import html
    return ("<blockquote>" + html.escape(text) + "<cite>" + html.escape(author)
            + "</cite></blockquote>")
