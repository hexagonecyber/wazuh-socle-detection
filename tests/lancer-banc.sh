#!/usr/bin/env bash
# Banc de test du socle : un Wazuh manager 4.14.4 D'ORIGINE, jetable (Docker), sans aucune autre règle personnalisée.
#   bash tests/lancer-banc.sh            (prérequis : Docker ; environ 2 minutes)
# 1) le moteur doit accepter le fichier sans ignorer aucune règle (wazuh-analysisd -t) ;
# 2) chaque cas de tests/cas_socle.py est injecté dans la file d'entrée du moteur, au format de l'agent Windows,
#    et la règle obtenue est comparée à la règle attendue. Code de sortie 0 = tous les cas conformes.
set -euo pipefail
ICI=$(cd "$(dirname "$0")/.." && pwd)
IMAGE=${IMAGE:-wazuh/wazuh-manager:4.14.4}
N=banc-socle-$$
docker run -d --rm --name "$N" "$IMAGE" >/dev/null
trap 'docker rm -f "$N" >/dev/null 2>&1 || true' EXIT
for i in $(seq 60); do docker exec "$N" test -S /var/ossec/queue/sockets/queue 2>/dev/null && break; sleep 3; done
docker cp "$ICI/rules/hc_socle.xml" "$N:/var/ossec/etc/rules/hc_socle.xml"
docker cp "$ICI/tests/cas_socle.py" "$N:/tmp/cas_socle.py"
docker exec "$N" bash -c '
chown wazuh:wazuh /var/ossec/etc/rules/hc_socle.xml
/var/ossec/bin/wazuh-analysisd -t > /tmp/t.log 2>&1 || { cat /tmp/t.log; exit 1; }
if grep -E "Rule .?2003[0-9]{2}|will be ignored" /tmp/t.log; then echo "ÉCHEC : une règle du socle est ignorée par le moteur"; exit 1; fi
echo "syntaxe conforme, aucune règle ignorée"
/var/ossec/bin/wazuh-control restart >/dev/null 2>&1
for i in $(seq 40); do test -S /var/ossec/queue/sockets/queue && break; sleep 3; done; sleep 10
/var/ossec/framework/python/bin/python3 /tmp/cas_socle.py'
