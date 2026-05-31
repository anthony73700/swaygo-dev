#!/usr/bin/env bash
# deploy.sh — collectstatic + pre-compress + restart
set -euo pipefail

VENV="/home/debian/webs/swaygo-dev/.env/bin/python"
MANAGE="/home/debian/webs/swaygo-dev/swaygo/manage.py"
STATIC_DIR="/var/www/swaygo/static"
SERVICE="swaygofr.service"

echo "==> collectstatic"
cd /home/debian/webs/swaygo-dev/swaygo
"$VENV" "$MANAGE" collectstatic --noinput

echo "==> pre-compressing static files (brotli + gzip)"
find "$STATIC_DIR" -type f \
  \( -name "*.css" -o -name "*.js" -o -name "*.svg" \
     -o -name "*.woff2" -o -name "*.woff" -o -name "*.ttf" \
     -o -name "*.json" -o -name "*.xml" \) | while read -r f; do
    # Skip files that are already compressed artifacts
    [[ "$f" == *.br || "$f" == *.gz ]] && continue
    # Recompress if source is newer than compressed artifact
    if [ ! -f "${f}.br" ] || [ "$f" -nt "${f}.br" ]; then
      brotli -q 6 --keep -f "$f"
    fi
    if [ ! -f "${f}.gz" ] || [ "$f" -nt "${f}.gz" ]; then
      gzip -9 -k -f "$f"
    fi
done

echo "==> restarting $SERVICE"
sudo systemctl restart "$SERVICE"

echo "==> done"
