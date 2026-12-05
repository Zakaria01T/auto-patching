def quote_block(author, text):
    html = "<blockquote>" + text
    return html + "<cite>" + author + "</cite></blockquote>"
