#!/usr/bin/env python3
"""bot-defender — send a text file by SMTP using /etc/bot-defender/mail.conf.

Usage: sendmail.py <mail.conf> <file> <subject>
"""
import configparser
import smtplib
import ssl
import sys
from email.message import EmailMessage


def main():
    if len(sys.argv) != 4:
        sys.exit(__doc__)
    cfg = configparser.ConfigParser()
    cfg.read(sys.argv[1])
    m = cfg["mail"]
    msg = EmailMessage()
    msg["Subject"] = sys.argv[3]
    msg["From"] = m["from"]
    msg["To"] = m["to"]
    with open(sys.argv[2], errors="replace") as fh:
        msg.set_content(fh.read())
    port = int(m.get("port", "587"))
    ctx = ssl.create_default_context()
    if m.get("tls", "starttls") == "ssl":
        s = smtplib.SMTP_SSL(m["host"], port, context=ctx, timeout=60)
    else:
        s = smtplib.SMTP(m["host"], port, timeout=60)
        s.starttls(context=ctx)
    if m.get("user"):
        s.login(m["user"], m["password"])
    s.send_message(msg)
    s.quit()
    print("mailed to", m["to"])


if __name__ == "__main__":
    main()
