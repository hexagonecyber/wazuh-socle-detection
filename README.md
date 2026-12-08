<a id="haut"></a>
<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/banniere-sombre.png">
    <img alt="Socle de détection Wazuh — Hexagone Cyber" src="docs/images/banniere-clair.png" width="100%">
  </picture>
</p>

<p align="center">
  <a href="https://github.com/hexagonecyber/wazuh-socle-detection/actions/workflows/banc.yml"><img alt="Banc de test" src="https://github.com/hexagonecyber/wazuh-socle-detection/actions/workflows/banc.yml/badge.svg"></a>
  <img alt="Wazuh 4.14.4" src="https://img.shields.io/badge/Wazuh-4.14.4-213155">
  <img alt="18 règles" src="https://img.shields.io/badge/r%C3%A8gles-18-BB181C">
  <img alt="38 cas de test" src="https://img.shields.io/badge/cas%20de%20test-38-213155">
  <a href="#️-couverture-mitre-attck"><img alt="MITRE ATT&CK" src="https://img.shields.io/badge/MITRE%20ATT%26CK-13%20techniques-BB181C"></a>
  <a href="LICENSE.md"><img alt="Licence DRL 1.1" src="https://img.shields.io/badge/licence-DRL%201.1-4A5568"></a>
  <a href="https://www.youtube.com/@HexagoneCyber"><img alt="YouTube" src="https://img.shields.io/badge/YouTube-Hexagone%20Cyber-BB181C?logo=youtube&logoColor=white"></a>
</p>

<p align="center">
  <b>18 règles Wazuh qui transforment des gestes d'attaque silencieux en alertes de niveau 12.</b><br>
  <sub>Création de compte, groupes sensibles, services suspects, Defender coupé, Kerberoasting, vol d'identifiants, exfiltration, rançongiciel.<br>
  🇫🇷 Français · <a href="#-english">🇬🇧 English</a></sub>
</p>

---

## 📑 Sommaire
- [🎯 Le problème : des attaques visibles… mais sans ticket](#-le-problème--des-attaques-visibles-mais-sans-ticket)
- [🏗️ Comment le socle s'insère dans Wazuh](#️-comment-le-socle-sinsère-dans-wazuh)
- [🔬 Méthode](#-méthode)
- [🛡️ Couverture MITRE ATT&CK](#️-couverture-mitre-attck)
- [⚡ Installation](#-installation)
- [📋 Les 18 règles](#-les-18-règles)
- [🔍 Exemple : vol d'identifiants par comsvcs MiniDump](#-exemple--vol-didentifiants-par-comsvcs-minidump)
- [🧪 Tester](#-tester)
- [⚠️ Limites](#️-limites)
- [🤝 Contribuer · 💼 Accompagnement](#-contribuer--accompagnement)

## 🎯 Le problème : des attaques visibles… mais sans ticket

Dans un Wazuh d'origine, beaucoup de gestes d'attaque courants **arrivent bien dans le SIEM**, mais avec un niveau
**inférieur à 12**, le seuil habituel de création de ticket. Ils sont donc consultables a posteriori… et personne n'est
prévenu au moment où ça se passe.

Nous l'avons mesuré en rejouant un scénario d'attaque complet sur un parc supervisé : plusieurs étapes **sont passées
sans aucun ticket**. Chaque règle de ce socle correspond à un de ces trous.

Ce socle comble exactement ces trous, sans rien modifier de Wazuh :

| | Wazuh d'origine | Avec le socle |
|---|---|---|
| Ajout d'un membre au groupe *Admins du domaine* | ✅ journalisé, ❌ pas de ticket | 🔴 **niveau 12**, T1098 |
| `rundll32 comsvcs.dll, MiniDump` sur LSASS | ✅ journalisé (Sysmon), ❌ pas de ticket | 🔴 **niveau 12**, T1003.001 |
| 6 tickets Kerberos RC4 pour 6 services en 5 minutes | ✅ journalisé, ❌ pas de ticket | 🔴 **niveau 12**, T1558.003 |
| `Set-MpPreference -DisableRealtimeMonitoring $true` | ✅ journalisé, ❌ pas de ticket | 🔴 **niveau 12**, T1562.001 |

## 🏗️ Comment le socle s'insère dans Wazuh

<p align="center"><img alt="Schéma : journaux Windows, règles Wazuh d'origine, socle, alerte de niveau 12, banc de test" src="docs/images/architecture.png" width="100%"></p>

Chaque règle du socle **s'accroche à une règle ou un groupe de Wazuh d'origine** (`if_sid`, `if_group`) et ne se
déclenche que sur un **motif étroit**. Aucune règle d'origine n'est modifiée : pour revenir en arrière, il suffit de
retirer le fichier.

## 🔬 Méthode

```mermaid
flowchart LR
    A["🎭 Chaîne d'attaque AD<br/>rejouée sur un parc supervisé"] --> B["🔎 Étapes arrivées<br/>SANS ticket"]
    B --> C["📊 Bruit réel mesuré<br/>sur 30 jours de production"]
    C --> D["✍️ Motif étroit, accroché<br/>à une règle d'origine"]
    D --> E["🧪 Un cas qui DOIT déclencher<br/>+ un cas voisin réel qui ne doit PAS"]
    E --> F["🐳 Banc : Wazuh 4.14.4<br/>d'origine, jetable"]
    F --> G{"38 cas<br/>conformes ?"}
    G -- non --> D
    G -- oui --> H["✅ Production<br/>+ rejoué en CI chaque semaine"]
```

Trois principes :
- 🎯 **Pas de règle sans bruit mesuré** : chaque motif a été confronté à 30 jours d'événements de production avant
  d'être relevé au niveau 12.
- 🧪 **Pas de règle sans preuve** : un cas qui doit la déclencher, et un cas voisin réaliste (le bruit réellement observé)
  qui ne doit pas.
- ↩️ **Retour arrière immédiat** : un seul fichier, aucune règle d'origine touchée.

## 🛡️ Couverture MITRE ATT&CK

| Tactique | Techniques |
|---|---|
| Persistance | T1098 Manipulation de compte · T1136.002 Compte de domaine · T1543.003 Service Windows · T1053.005 Tâche planifiée |
| Exécution | T1569.002 Exécution de service · T1204 Exécution par l'utilisateur |
| Évasion | T1562.001 Désactivation des outils de sécurité |
| Accès aux identifiants | T1110 Force brute · T1558.003 Kerberoasting · T1003.001 Mémoire de LSASS |
| Exfiltration | T1048 Protocole alternatif · T1567 Service Web |
| Impact | T1486 Chiffrement de données (rançongiciel) |

🗺️ Couche prête à l'emploi : [`docs/attack-navigator.json`](docs/attack-navigator.json) —
[ouvrir dans ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/#layerURL=https%3A%2F%2Fraw.githubusercontent.com%2Fhexagonecyber%2Fwazuh-socle-detection%2Fmain%2Fdocs%2Fattack-navigator.json).

## ⚡ Installation

```bash
# 1. Vérifier que la plage 200375-200393 est libre sur votre manager (sinon, renumérotez)
grep -rhoE 'rule id="2003(7[5-9]|8[0-9]|9[0-3])"' /var/ossec/etc/rules/

# 2. Installer
cp rules/hc_socle.xml /var/ossec/etc/rules/
chown wazuh:wazuh /var/ossec/etc/rules/hc_socle.xml
/var/ossec/bin/wazuh-analysisd -t      # doit répondre sans erreur ni « will be ignored »
systemctl restart wazuh-manager
```

<details>
<summary><b>📡 Prérequis côté postes Windows (sources à collecter)</b></summary>

| Source | Nécessaire pour |
|---|---|
| Audit « Gestion des comptes » et « Gestion des groupes de sécurité » (succès) | 200375, 200376, 200377 |
| Audit « Autres événements d'accès aux objets » (4698) | 200380 |
| Audit « Opérations de ticket du service Kerberos » sur les contrôleurs de domaine | 200384, 200385 |
| Sysmon (événements 1 et 11) collecté par l'agent | 200381, 200382, 200386, 200389, 200392 |
| Journalisation des blocs de script PowerShell (4104) collectée | 200383, 200387, 200388, 200391 |
| Canal `Microsoft-Windows-Windows Defender/Operational` collecté | 200379, 200393 |

Si vous utilisez des packs de règles PowerShell supplémentaires, 200383, 200387, 200388 et 200391 restent évaluées :
elles sont rattachées au groupe `powershell`, et non à une règle précise.
</details>

## 📋 Les 18 règles

| Règle | Niveau | Ce qu'elle détecte | MITRE ATT&CK |
|---|---|---|---|
| 200375 | 🔴 12 | membre ajouté à un groupe sensible (reconnu par SID, annuaire FR ou EN) | T1098 |
| 200376 | 🔴 12 | compte créé | T1136.002 |
| 200377 | 🔴 12 | compte sensible verrouillé (attaque par mots de passe probable) | T1110 |
| 200378 | 🔴 12 | nouveau service suspect (type PsExec, `cmd /c`…) | T1543.003, T1569.002 |
| 200379 | 🔴 12 | protection en temps réel de Defender désactivée | T1562.001 |
| 200380 | 🔴 12 | tâche planifiée créée par une personne | T1053.005 |
| 200381 | 🔴 12 | `schtasks /create` (Sysmon) | T1053.005 |
| 200382 | 🔴 12 | envoi de fichier vers l'extérieur par HTTP (exfiltration possible) | T1048, T1567 |
| 200383 | 🔴 12 | script PowerShell envoyant un fichier par HTTP | T1048 |
| 200384 | ⚪ 2 | ticket Kerberos RC4 demandé (règle de comptage) | — |
| 200385 | 🔴 12 | Kerberoasting probable : tickets RC4 pour plusieurs services | T1558.003 |
| 200386 | 🔴 12 | copie de la mémoire d'un processus par comsvcs MiniDump | T1003.001 |
| 200387 | 🔴 12 | script PowerShell utilisant comsvcs MiniDump | T1003.001 |
| 200388 | 🔴 12 | désactivation de Defender par `Set-MpPreference -Disable…` | T1562.001 |
| 200389 | 🔴 12 | tentative de désactivation de Defender (ligne de commande) | T1562.001 |
| 200391 | 🔴 12 | script PowerShell déposant une note de rançon | T1486 |
| 200392 | 🔴 12 | note de rançon créée sur le disque | T1486 |
| 200393 | 🔴 12 | menace détectée par Defender, avec chemin et action | T1204 |

## 🔍 Exemple : vol d'identifiants par comsvcs MiniDump

Commande observée sur un poste (Sysmon, événement 1) :

```text
rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump 4242 C:\t\n.dmp full
```

| | Wazuh d'origine | Avec le socle |
|---|---|---|
| **Règle** | événement Sysmon générique, sous le seuil | **200386 · niveau 12** |
| **Description** | création de processus | HC socle : copie de la mémoire d'un processus par comsvcs MiniDump (vol d'identifiants) : rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump 4242 C:\t\n.dmp full |
| **MITRE** | — | T1003.001 — Mémoire de LSASS |

Et son cas voisin, qui ne doit **pas** déclencher : `rundll32.exe shell32.dll,Control_RunDLL` (usage légitime courant).

## 🧪 Tester

```bash
bash tests/lancer-banc.sh       # Docker requis ; Wazuh 4.14.4 d'origine jetable, environ 2 minutes
```
Le banc vérifie que le moteur accepte le fichier **sans ignorer aucune règle**, puis injecte 38 cas au format de l'agent
Windows et compare la règle obtenue à la règle attendue. Il tourne aussi
[en intégration continue](https://github.com/hexagonecyber/wazuh-socle-detection/actions/workflows/banc.yml) à chaque
modification et chaque lundi.

## ⚠️ Limites
- Écrit et prouvé sur **Wazuh 4.14.4**. Les versions 4.7 à 4.13 utilisent d'autres règles parentes pour certaines
  détections : testez avec `IMAGE=wazuh/wazuh-manager:<version> bash tests/lancer-banc.sh`.
- Le seuil de Kerberoasting (5 services en 5 minutes) est un point de départ : ajustez-le à votre parc.
- Une règle ne détecte que ce qui est collecté : vérifiez les prérequis côté Windows ci-dessus.

## 🤝 Contribuer · 💼 Accompagnement
- 🐛 Faux positif, nouvelle détection : [ouvrir un ticket](../../issues/new/choose) — voir [CONTRIBUTING.md](CONTRIBUTING.md).
- 🔐 Vulnérabilité : [SECURITY.md](SECURITY.md).
- 💼 Intégration, mesure de votre couverture de détection, exploitation opérée : [SUPPORT.md](SUPPORT.md) · contact@hexagonecyber.com
- 📺 Démonstrations vidéo : [youtube.com/@HexagoneCyber](https://www.youtube.com/@HexagoneCyber)
- 🧩 Voir aussi : [honeypot-cowrie-wazuh](https://github.com/hexagonecyber/honeypot-cowrie-wazuh) — un honeypot exposé à Internet qui ne peut rien joindre, et 16 règles Wazuh.

## 🇬🇧 English
**18 Wazuh 4.14 rules** that raise common attack steps to **level 12** — the usual ticketing threshold — where stock
Wazuh logs them below it: account creation, sensitive group changes, suspicious services, Defender tampering, scheduled
tasks, HTTP exfiltration, Kerberoasting, comsvcs MiniDump credential theft, ransom notes. Mapped to **13 MITRE ATT&CK
techniques**. Built on stock parent rules only (nothing modified, one-file rollback), each with a triggering case and a
realistic negative case from 30 days of production noise, proven by a disposable test bench (38 cases) run in CI on every
change and weekly. Licence: DRL 1.1. Issues and pull requests welcome.

---
<p align="center">
  <b>Hexagone Cyber</b> — cyberdéfense souveraine et open source<br>
  <a href="https://hexagonecyber.com">hexagonecyber.com</a> · contact@hexagonecyber.com · <a href="https://www.youtube.com/@HexagoneCyber">YouTube</a><br>
  <sub>Licence <a href="LICENSE.md">Detection Rule License 1.1</a>. Wazuh est une marque de Wazuh, Inc. ; projet non affilié. · <a href="#haut">⬆ Haut de page</a></sub>
</p>
