#!/usr/bin/env bash
# Essai de Lumi Sentinelle Lite dans un vrai WordPress (Docker, cloud de Claude), Internet coupé et simulé.
# Usage : bash lancer-essai-lite.sh DOSSIER_EXTENSION  (versions de PHP : variable PHPS, par défaut "8.1 8.3 8.5")
set -u
EXT="$(cd "$1" && pwd)"; ICI="$(cd "$(dirname "$0")" && pwd)"
OUTILS="${LUMI_OUTILS:-$HOME/.cache/lumi-tests}"; PHPS="${PHPS:-8.1 8.3 8.5}"
ID="lsl$$"; MDP="$(head -c 18 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 20)"; TRAVAIL="$(mktemp -d)"
OUI=0; NON=0
ligne() { if [ "$2" = 0 ]; then echo "  OUI  $1"; OUI=$((OUI+1)); else echo "  NON  $1 ${3:-}"; NON=$((NON+1)); fi; }
menage() { docker rm -f $(docker ps -aq --filter "name=$ID") >/dev/null 2>&1; docker network rm "$ID-net" >/dev/null 2>&1; }
trap menage EXIT
docker network create "$ID-net" >/dev/null
docker run -d --name "$ID-db" --network "$ID-net" -e MARIADB_ROOT_PASSWORD="$MDP" mariadb:11.4 >/dev/null
for i in $(seq 1 40); do docker exec "$ID-db" mariadb -uroot -p"$MDP" -e 'select 1' >/dev/null 2>&1 && break; sleep 1; done
wpcli() { docker exec -w /var/www/html "$ID-wp$1" php -d memory_limit=512M /outils/wpcli/vendor/wp-cli/wp-cli/php/boot-fs.php --allow-root "${@:2}"; }
for v in $PHPS; do
  echo "== Vrai WordPress + PHP $v"
  docker image inspect "wordpress:php$v-apache" >/dev/null 2>&1 || docker pull -q "wordpress:php$v-apache" >/dev/null
  S="$TRAVAIL/site-$v"; cp -r "$OUTILS/wordpress-core" "$S"; mkdir -p "$S/wp-content/mu-plugins"
  cp "$ICI/faux-reseau-lite.php" "$S/wp-content/mu-plugins/"
  cat > "$S/wp-config.php" <<CFG
<?php
define( 'DB_NAME', 'wp${v//./}' ); define( 'DB_USER', 'root' ); define( 'DB_PASSWORD', '$MDP' ); define( 'DB_HOST', '$ID-db' );
define( 'DB_CHARSET', 'utf8mb4' ); define( 'DB_COLLATE', '' );
\$table_prefix = 'wp_';
foreach ( array( 'AUTH_KEY', 'SECURE_AUTH_KEY', 'LOGGED_IN_KEY', 'NONCE_KEY', 'AUTH_SALT', 'SECURE_AUTH_SALT', 'LOGGED_IN_SALT', 'NONCE_SALT' ) as \$k ) { define( \$k, '$MDP-' . \$k ); }
define( 'WP_DEBUG', true ); define( 'WP_DEBUG_LOG', true ); define( 'WP_DEBUG_DISPLAY', false );
define( 'DISABLE_WP_CRON', true ); define( 'AUTOMATIC_UPDATER_DISABLED', true ); define( 'FS_METHOD', 'direct' );
if ( ! defined( 'ABSPATH' ) ) { define( 'ABSPATH', __DIR__ . '/' ); }
require_once ABSPATH . 'wp-settings.php';
CFG
  chmod -R a+rwX "$S"
  docker run -d --name "$ID-wp$v" --network "$ID-net" -v "$S:/var/www/html" -v "$OUTILS/wpcli:/outils/wpcli:ro" -v "$ICI:/essais:ro" -v "$EXT:/ext:ro" "wordpress:php$v-apache" >/dev/null
  for i in $(seq 1 30); do docker exec "$ID-wp$v" curl -s -o /dev/null http://localhost/ 2>/dev/null && break; sleep 1; done
  docker exec "$ID-db" mariadb -uroot -p"$MDP" -e "CREATE DATABASE wp${v//./}" >/dev/null 2>&1
  docker exec "$ID-wp$v" sh -c ': > /var/www/html/wp-content/debug.log; chmod 666 /var/www/html/wp-content/debug.log'
  wpcli "$v" core install --url=http://localhost --title="Site de test" --admin_user=justintest --admin_password="$MDP" --admin_email=test@example.com --skip-email >/dev/null 2>&1
  wpcli "$v" option update timezone_string Europe/Paris >/dev/null 2>&1
  docker exec "$ID-wp$v" sh -c 'cp -r /ext /var/www/html/wp-content/plugins/lumi-sentinelle-lite && chown -R www-data /var/www/html/wp-content/plugins/lumi-sentinelle-lite'
  out="$(wpcli "$v" plugin activate lumi-sentinelle-lite 2>&1)"; echo "$out" | grep -qi "activated"; ligne "PHP $v · activation" $? "$out"
  wpcli "$v" eval-file /essais/tests-wordpress-lite.php 2>&1 | tee "$TRAVAIL/r$v.txt" | grep -E ' : (OUI|NON)' | while IFS= read -r l; do echo "  PHP $v · $l"; done
  n_ok=$(grep -c ' : OUI' "$TRAVAIL/r$v.txt"); n_ko=$(grep -c ' : NON' "$TRAVAIL/r$v.txt"); OUI=$((OUI+n_ok)); NON=$((NON+n_ko))
  [ "$n_ok" -gt 0 ] || { echo "  NON  PHP $v · essais pas lancés :"; tail -5 "$TRAVAIL/r$v.txt"; NON=$((NON+1)); }
  docker exec "$ID-wp$v" curl -s -o /dev/null -w '%{http_code}' http://localhost/ | grep -q 200; ligne "PHP $v · page d'accueil en 200" $?
  wpcli "$v" plugin deactivate lumi-sentinelle-lite >/dev/null 2>&1
  ! wpcli "$v" cron event list --fields=hook 2>/dev/null | grep -q lumi_sentinelle_lite; ligne "PHP $v · désactivation : tâche du jour retirée" $?
  wpcli "$v" plugin uninstall lumi-sentinelle-lite >/dev/null 2>&1
  n=$(wpcli "$v" option list --search='lumi_sentinelle_lite%' --format=count 2>/dev/null); [ "$n" = 0 ]; ligne "PHP $v · désinstallation : 0 réglage restant ($n)" $?
  dep="$( { docker logs "$ID-wp$v" 2>&1; docker exec "$ID-wp$v" cat /var/www/html/wp-content/debug.log 2>/dev/null; cat "$TRAVAIL/r$v.txt"; } | grep -E 'PHP (Fatal|Parse|Deprecated|Warning|Notice)' | grep -c 'lumi-sentinelle-lite')"
  [ "$dep" = 0 ]; ligne "PHP $v · journal PHP : $dep erreur ou avis de l'extension (0 attendu)" $?
  if [ "$v" = "$(echo $PHPS | awk '{print $NF}')" ]; then
    echo "== Plugin Check (outil officiel de WordPress.org), PHP $v"
    docker exec "$ID-wp$v" sh -c 'cp -r /ext /var/www/html/wp-content/plugins/lumi-sentinelle-lite'
    docker cp -q "$OUTILS/plugin-check" "$ID-wp$v:/var/www/html/wp-content/plugins/plugin-check"
    wpcli "$v" plugin activate plugin-check >/dev/null 2>&1
    wpcli "$v" plugin check lumi-sentinelle-lite --format=csv --fields=file,line,type,code,message > "$ICI/plugin-check-resultat.csv" 2>&1
    err=$(grep -c ',ERROR,' "$ICI/plugin-check-resultat.csv"); war=$(grep -c ',WARNING,' "$ICI/plugin-check-resultat.csv")
    grep -q -i "error:" "$ICI/plugin-check-resultat.csv" && head -3 "$ICI/plugin-check-resultat.csv"
    grep -q -E "No errors found|^file,line,type" "$ICI/plugin-check-resultat.csv"; ligne "Plugin Check s'est vraiment lancé" $? "$(head -2 "$ICI/plugin-check-resultat.csv")"
    [ "$err" = 0 ]; ligne "Plugin Check : $err ERROR, $war WARNING (détail : tests/plugin-check-resultat.csv)" $?
  fi
done
echo; echo "Contrôles : $OUI/$((OUI+NON)) OUI"
[ "$NON" = 0 ]
