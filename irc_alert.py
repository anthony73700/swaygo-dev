#!/usr/bin/env python3
"""
irc_alert.py — Write a security alert to the irc_bot named pipe.

Usage:
    irc_alert.py "message text"

The irc_bot daemon reads from the pipe and forwards to IRC.
If the bot is not running the message is lost and a warning is logged to syslog.

Called by: fail2ban actions, Django logging handler, axes signal, SSH PAM hook.
"""
import os
import sys
import syslog

PIPE_PATH = "/home/debian/webs/swaygo-dev/irc-alert.pipe"


def send_alert(message: str) -> None:
    fd = os.open(PIPE_PATH, os.O_WRONLY | os.O_NONBLOCK)
    try:
        os.write(fd, (message.strip() + "\n").encode("utf-8", errors="replace"))
    finally:
        os.close(fd)


if __name__ == "__main__":
    msg = " ".join(sys.argv[1:]).strip() if len(sys.argv) > 1 else "Security alert"
    try:
        send_alert(msg)
    except Exception as exc:
        syslog.syslog(syslog.LOG_WARNING, f"irc_alert.py: pipe write failed — {exc}")
        sys.exit(1)
