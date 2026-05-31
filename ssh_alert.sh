#!/bin/bash
# ssh_alert.sh — Sends an IRC alert on successful SSH login.
# Called by PAM via: session optional pam_exec.so seteuid /path/ssh_alert.sh

# Only fire on session open, not close
[ "${PAM_TYPE}" = "open_session" ] || exit 0

IP="${PAM_RHOST:-unknown}"
USER="${PAM_USER:-unknown}"

/home/debian/webs/swaygo-dev/.env/bin/python \
    /home/debian/webs/swaygo-dev/irc_alert.py \
    "[SSH] Login: ${USER} from ${IP}" &

exit 0  # never block the login
