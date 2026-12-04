# Socle de détection Wazuh — Hexagone Cyber

18 règles Wazuh qui relèvent au **niveau 12** (seuil habituel de création de ticket) des gestes d'attaque courants
qui, dans un Wazuh d'origine, **arrivent dans le SIEM mais restent sous ce seuil** : création de compte, ajout à un
groupe sensible, service suspect, désactivation de Defender, tâche planifiée, exfiltration HTTP, Kerberoasting, vol
d'identifiants par comsvcs MiniDump, note de rançon.

Ce socle est issu de nos tests de détection en conditions réelles : un scénario d'attaque complet rejoué sur un parc
supervisé a montré que plusieurs étapes passaient sans ticket. Chaque règle a été écrite **après mesure du bruit sur
30 jours de production**, avec un motif étroit, et chacune est accompagnée d'un cas voisin réaliste qui ne doit pas la
déclencher.

## Principes
- **Aucune règle d'origine modifiée** : chaque règle s'accroche à une règle de Wazuh 4.14 (jeu d'origine, sans pack tiers).
- **Prouvé au banc** : 38 cas (déclenchement + cas voisins) joués dans un Wazuh 4.14.4 d'origine jetable.
- **Retour arrière immédiat** : retirer le fichier et redémarrer le manager.

## Règles

| Règle | Niveau | Ce qu'elle détecte | MITRE ATT&CK |
|---|---|---|---|
| 200375 | 12 | membre ajouté au groupe sensible … (…) par … | T1098 |
| 200376 | 12 | compte créé « … » par … | T1136.002 |
| 200377 | 12 | compte sensible verrouillé « … » (attaque par mots de passe probable) | T1110 |
| 200378 | 12 | nouveau service suspect « … » : … | T1543.003, T1569.002 |
| 200379 | 12 | protection en temps réel de Defender DÉSACTIVÉE | T1562.001 |
| 200380 | 12 | tâche planifiée « … » créée par … | T1053.005 |
| 200381 | 12 | création de tâche planifiée par … : … | T1053.005 |
| 200382 | 12 | envoi de fichier vers l'extérieur par HTTP (exfiltration possible) : … | T1048, T1567 |
| 200383 | 12 | script PowerShell envoyant un fichier par HTTP (exfiltration possible) | T1048 |
| 200384 | 2 | ticket de service Kerberos RC4 demandé par … pour … | — |
| 200385 | 12 | Kerberoasting probable — … demande des tickets RC4 pour plusieurs services | T1558.003 |
| 200386 | 12 | copie de la mémoire d'un processus par comsvcs MiniDump (vol d'identifiants) : … | T1003.001 |
| 200387 | 12 | script PowerShell copiant la mémoire d'un processus par comsvcs MiniDump (vol d'identifiants) | T1003.001 |
| 200388 | 12 | tentative de désactivation de Defender par PowerShell (Set-MpPreference -Disable…) | T1562.001 |
| 200389 | 12 | tentative de désactivation de Defender : … | T1562.001 |
| 200391 | 12 | script PowerShell déposant une note de rançon (rançongiciel probable) | T1486 |
| 200392 | 12 | note de rançon créée : … (rançongiciel probable) | T1486 |
| 200393 | 12 | Windows Defender : menace « … » (…) détectée — … — action : … | T1204 |

## Prérequis côté postes Windows
| Source | Nécessaire pour |
|---|---|
| Audit « Gestion des comptes » et « Gestion des groupes de sécurité » (succès) | 200375, 200376, 200377 |
| Audit « Autres événements d'accès aux objets » (4698) | 200380 |
| Audit « Opérations de ticket du service Kerberos » sur les contrôleurs de domaine | 200384, 200385 |
| Sysmon (événements 1 et 11) collecté par l'agent | 200381, 200382, 200386, 200389, 200392 |
| Journalisation des blocs de script PowerShell (4104) collectée | 200383, 200387, 200388, 200391 |
| Canal `Microsoft-Windows-Windows Defender/Operational` collecté | 200379, 200393 |

## Installation
```bash
cp rules/hc_socle.xml /var/ossec/etc/rules/
chown wazuh:wazuh /var/ossec/etc/rules/hc_socle.xml
/var/ossec/bin/wazuh-analysisd -t      # doit répondre sans erreur ni « will be ignored »
systemctl restart wazuh-manager
```
Avant d'installer, vérifiez que la plage **200375-200393** est libre sur votre manager
(`grep -rhoE 'rule id="2003(7[5-9]|8[0-9]|9[0-3])"' /var/ossec/etc/rules/`). Sinon, renumérotez.

Si vous utilisez des packs de règles PowerShell supplémentaires, les règles 200383, 200387, 200388 et 200391 restent
évaluées : elles sont rattachées au groupe `powershell`, et non à une règle précise.

## Tester
```bash
bash tests/lancer-banc.sh       # Docker requis ; démarre un Wazuh 4.14.4 d'origine jetable, environ 2 minutes
```

## Limites
- Écrit et prouvé sur Wazuh 4.14.4. Les versions 4.7 à 4.13 utilisent d'autres règles parentes pour certaines
  détections : testez avec `IMAGE=wazuh/wazuh-manager:<version> bash tests/lancer-banc.sh`.
- Annuaire en français ou en anglais : les groupes sensibles sont reconnus par SID, indépendamment de la langue.
- Le seuil de Kerberoasting (5 services en 5 minutes) est un point de départ : ajustez-le à votre parc.

## Contribuer, support
Retours, faux positifs, nouvelles détections : voir [CONTRIBUTING.md](CONTRIBUTING.md).
Accompagnement à l'intégration et exploitation opérée : voir [SUPPORT.md](SUPPORT.md).

## English summary
18 Wazuh 4.14 rules raising common attack steps (account creation, sensitive group changes, suspicious services,
Defender tampering, scheduled tasks, HTTP exfiltration, Kerberoasting, comsvcs MiniDump, ransom notes) to level 12.
Built on stock Wazuh parent rules only, each with a triggering case and a realistic negative case, proven by a
disposable test bench (`bash tests/lancer-banc.sh`, 38 cases). Licence: DRL 1.1. Issues and pull requests welcome.

---
**Hexagone Cyber** — cyberdéfense souveraine et open source · https://hexagonecyber.com · contact@hexagonecyber.com
Licence : [Detection Rule License 1.1](LICENSE.md). Wazuh est une marque de Wazuh, Inc. ; projet non affilié.
