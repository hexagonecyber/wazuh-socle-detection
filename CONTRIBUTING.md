# Contribuer

Merci de votre intérêt pour Socle de détection Wazuh. Toute contribution est la bienvenue : retour d'expérience, faux positif,
détection manquante, correction de documentation, traduction.

## Signaler un problème ou proposer une amélioration
Ouvrez un ticket (*issue*) avec le modèle adapté. Pour un faux positif ou une détection manquante, joignez **un
événement d'exemple anonymisé** (remplacez noms, domaines et adresses par des valeurs fictives, par exemple les plages
de documentation 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) et la version de Wazuh utilisée.

## Proposer une modification (*pull request*)
1. Une modification = un sujet.
2. Toute règle nouvelle ou modifiée s'accompagne de **deux cas de test** dans `tests/cas_socle.py` : un cas qui DOIT la
   déclencher et un cas voisin, réaliste, qui ne doit PAS la déclencher.
3. Le banc de test doit passer : `bash tests/lancer-banc.sh` (Docker requis, environ 2 minutes).
4. Expliquez dans la description le geste d'attaque visé, la technique MITRE ATT&CK et le bruit éventuel observé.

## Licence des contributions
En contribuant, vous acceptez que votre contribution soit publiée sous la licence du dépôt (Detection Rule License (DRL) 1.1 — voir LICENSE.md).

## Code de conduite
Échanges courtois, factuels et bienveillants. Les propos insultants ou discriminatoires entraînent la fermeture du ticket.
