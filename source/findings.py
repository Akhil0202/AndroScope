"""One shape for every result, so the text report and the web page can share it."""

SEVERITIES = ("High", "Medium", "Low", "Info")

def finding(severity, section, title, location="", fix=""):
    return {"severity": severity, "section": section, "title": title, "location": location, "fix": fix}
