<div align="center">

<img src="src/icons/icon-128.png" alt="" width="96" height="96">

# Vigie

**L'assistant de triage des analystes SOC N1, dans le navigateur.**

[![CI](https://github.com/eldriic/graylog-abuseipdb/actions/workflows/ci.yml/badge.svg)](https://github.com/eldriic/graylog-abuseipdb/actions/workflows/ci.yml)
![Firefox](https://img.shields.io/badge/Firefox-142%2B-FF7139?logo=firefoxbrowser&logoColor=white)
![Chrome](https://img.shields.io/badge/Chrome%20%2F%20Edge%20%2F%20Brave-116%2B-4285F4?logo=googlechrome&logoColor=white)
![License](https://img.shields.io/badge/license-MIT-green)

</div>

---

Ouvrez une alerte dans votre EDR, un événement dans votre SIEM, un e-mail
signalé… puis cliquez sur l'icône **Vigie** : les **hashes**, **domaines**,
**URL** et **adresses IP** de la page sont extraits automatiquement et
qualifiés — **VirusTotal** pour les fichiers, domaines et URL, **AbuseIPDB**
pour les IP, et à la demande **MalwareBazaar**, **GreyNoise** et **AlienVault
OTX**. Un clic copie le résumé complet, défangé, prêt à coller dans votre
ticket.

Sur les outils que vous autorisez (Graylog, console EDR…), Vigie ajoute en plus
un badge de score à côté de chaque IP — et, en option, de chaque hash —
directement dans la page.

> Anciennement **Graylog AbuseIPDB Lookup**. Les paramètres, la clé AbuseIPDB
> et les sites autorisés sont conservés lors de la mise à jour.

<p align="center">
  <img src="docs/images/popup.png" alt="Popup : hashes et IP de la page" width="270">
  &nbsp;
  <img src="docs/images/popup-details.png" alt="Popup : détail VirusTotal d'un hash" width="270">
  &nbsp;
  <img src="docs/images/settings.png" alt="Popup : paramètres et utilisation des API" width="270">
</p>

## Sommaire

- [Fonctionnalités](#fonctionnalités)
- [Navigateurs supportés](#navigateurs-supportés)
- [Installation](#installation)
- [Configuration](#configuration)
- [Utilisation](#utilisation)
- [Développement](#développement)
- [Confidentialité](#confidentialité)
- [Licence](#licence)

## Fonctionnalités

### Sur n'importe quelle page (popup)

- **Extraction automatique** des hashes (MD5, SHA-1, SHA-256), URL, domaines
  et IP de la page ouverte, y compris dans les iframes, les infobulles où les
  consoles EDR gardent le hash complet d'une valeur tronquée, les liens d'un
  e-mail et les indicateurs **défangés** (`hxxp`, `[.]`). Le domaine du site
  consulté est ignoré.
- **Hashes, domaines, URL → VirusTotal** : nombre de moteurs qui détectent
  l'indicateur (`54/71`), menace, nom et type du fichier, signataire,
  catégories et registrar d'un domaine, titre et redirection d'une URL…
  Indicateur inconnu de VirusTotal signalé comme tel.
- **IP → AbuseIPDB** : score d'abus, signalements, pays, ville, ISP, ASN, Tor.
- **Autres sources**, au dépliage d'un indicateur : **MalwareBazaar**
  (échantillon de malware connu), **GreyNoise** (scanner d'Internet ou service
  légitime connu), **AlienVault OTX** (pulses de menace), et lien
  **urlscan.io** pour les domaines.
- **Copier pour le ticket** : tous les indicateurs avec leur verdict, les
  autres sources consultées et le lien du rapport, en texte brut.
- **Format défangé** (activé par défaut) : `hxxps://exemple[.]com`,
  `203[.]0[.]113[.]7` à la copie, pour que rien ne soit cliquable dans le
  ticket.
- **Indicateurs connus** : VPN, proxys, outils internes… listés une fois
  (IP, plage CIDR, hash, domaine et ses sous-domaines), ils ne sont plus
  analysés ni signalés. Bouton **Marquer comme connu** dans le détail.
- **Un clic par indicateur** : copier ou ouvrir le rapport, copier toutes les
  valeurs ou tous les liens VT d'une section, export CSV.
- **Recherche manuelle** et **menu contextuel** (**Analyser « … » avec
  Vigie**) : IP, hash, domaine ou URL, défangés acceptés, type reconnu
  automatiquement.
- **Respect du quota VirusTotal** : les requêtes sont espacées (4 par minute
  avec une clé gratuite, réglable) au lieu d'être rejetées ; la file continue
  popup fermée et les résultats sont mis en cache.

### Dans les pages autorisées (badges)

- **Badge par IP** dans les tableaux et la vue détaillée d'un message : score,
  ville, pays, mention `TOR`, info-bulle détaillée avec liens AbuseIPDB et
  VirusTotal.
- **Badge par hash** (option, clé VirusTotal premium conseillée) : détections
  VirusTotal à côté de chaque hash d'une console EDR, 30 hashes maximum par
  page.
- **Alertes** : les lignes dont le score atteint le seuil d'alerte (75 % par
  défaut) sont surlignées, et le nombre d'IP et de hashes à risque s'affiche
  sur l'icône.
- **Détection automatique** des colonnes d'IP (par défaut), **champs au
  choix**, ou **toutes les IP** y compris dans le texte.

<p align="center">
  <img src="docs/images/hash-badges.png" alt="Badges VirusTotal à côté des hashes d'une console EDR" width="720">
</p>

### Partout

- **Économe en quota** : cache local (24 h par défaut), déduplication,
  limitation des requêtes simultanées, réserve de quota AbuseIPDB pour les
  recherches manuelles, suivi de l'utilisation.
- **Accès minimal** : une page n'est lue que quand vous ouvrez la popup dessus
  (ou si vous l'avez autorisée pour les badges) ; les IP privées ou réservées
  et les champs mot de passe ne sont jamais lus ni envoyés.

### Échelle de risque

| Couleur   | IP (score AbuseIPDB) | Hash, domaine, URL (moteurs VirusTotal) |
| --------- | -------------------- | --------------------------------------- |
| 🟢 Vert   | 0 %                  | 0 détection                      |
| 🟡 Jaune  | 1 – 24 %             | 1 – 2 détections, ou suspect     |
| 🟠 Orange | 25 – 74 %            | 3 – 9 détections                 |
| 🔴 Rouge  | 75 %+                | 10 détections ou plus            |
| 🔵 Bleu   | —                    | Inconnu de VirusTotal (`?`)      |
| 🩵 Cyan   | Indicateur connu (`connu`) | Indicateur connu (`connu`)       |
| ⚪ Gris   | IP privée / réservée, ou réserve de quota atteinte | En attente, ou pas de clé |

## Navigateurs supportés

| Navigateur                          | Build          | Manifest |
| ----------------------------------- | -------------- | -------- |
| Firefox 142+                        | `dist/firefox` | V2       |
| Chrome, Edge, Brave, Opera, Vivaldi | `dist/chrome`  | V3       |

> Safari n'est pas supporté : la conversion exige macOS et Xcode
> (`xcrun safari-web-extension-converter`).

## Installation

Récupérez l'archive du navigateur voulu dans les
[Releases](https://github.com/eldriic/graylog-abuseipdb/releases), ou
construisez-la vous-même (voir [Développement](#développement)).

> 📘 **Guide pas à pas** (Chrome, Firefox, configuration, mise à jour,
> dépannage) : [docs/INSTALL.md](docs/INSTALL.md).

### Chrome, Edge, Brave, Opera, Vivaldi

1. Décompressez `vigie-chrome-<version>.zip` (ou utilisez `dist/chrome`).
2. Ouvrez `chrome://extensions` (`edge://extensions` sur Edge, `brave://extensions` sur Brave).
3. Activez le **Mode développeur**.
4. Cliquez sur **Charger l'extension non empaquetée** et sélectionnez le dossier.

### Firefox

Firefox n'installe de façon permanente que des extensions signées par Mozilla
(signature gratuite, sans publication sur le store) :

```bash
export WEB_EXT_API_KEY='user:xxxxxxxx:xxx'   # https://addons.mozilla.org/developers/addon/api/key/
export WEB_EXT_API_SECRET='…'
npm run sign:firefox
```

Le fichier `.xpi` signé est déposé dans `artifacts/` : glissez-le dans une
fenêtre Firefox.

Pour un test rapide sans signature : `about:debugging#/runtime/this-firefox` →
**Charger un module complémentaire temporaire** → `dist/firefox/manifest.json`
(retiré au redémarrage de Firefox).

## Configuration

### Clés API

Cliquez sur l'icône de l'extension → onglet **Paramètres** (le même panneau est
disponible dans les options du navigateur) :

- **AbuseIPDB** (IP) : clé gratuite sur
  [abuseipdb.com/account/api](https://www.abuseipdb.com/account/api),
  1 000 requêtes par jour ;
- **VirusTotal** (hashes) : clé gratuite sur
  [virustotal.com/gui/my-apikey](https://www.virustotal.com/gui/my-apikey),
  4 requêtes par minute et 500 par jour.

Chaque clé est facultative : sans clé VirusTotal, les hashes, domaines et URL
sont listés (et copiables) sans score. **Tester la clé** effectue une vraie
requête.

Sources complémentaires (carte **Sources complémentaires**), interrogées
seulement quand vous dépliez un indicateur :

- **MalwareBazaar** (hashes) : clé abuse.ch gratuite sur
  [auth.abuse.ch](https://auth.abuse.ch/), obligatoire ;
- **GreyNoise** (IP) : fonctionne sans clé avec une petite limite
  quotidienne, clé Community facultative ;
- **AlienVault OTX** (tous types) : fonctionne sans clé, clé facultative.

### Indicateurs connus

Carte **Indicateurs connus** : un indicateur par ligne, avec une note après
`#`. Ils ne sont jamais envoyés aux services, affichent « connu » et ne
déclenchent pas d'alerte.

```
203.0.113.0/24        # VPN sortant
intranet.exemple.fr   # couvre aussi les sous-domaines
44d88612fea8a8f36de82e1278abb02f  # outil de test
```

Le bouton **Marquer comme connu** du détail d'un indicateur ajoute une ligne
à cette liste.

### Badges dans les pages (facultatif)

La popup fonctionne sur n'importe quelle page sans autorisation préalable. Pour
avoir en plus des **badges à côté des IP**, directement dans un outil (Graylog,
SIEM, console réseau…), autorisez son site :

- ouvrez l'outil, cliquez sur l'icône de l'extension → **Activer** en bas de la
  liste des IP ;
- ou onglet **Paramètres** → **Badges dans les pages** → saisissez l'adresse
  (ex. `https://graylog.exemple.fr`) → **Ajouter**.

Le navigateur demande alors la permission d'accéder à ce site. L'autorisation
couvre tous les ports de l'hôte (`:9000` compris) ; elle se retire depuis la
même liste ou depuis les réglages d'extensions du navigateur.

### Paramètres

Chaque réglage est enregistré dès qu'il est modifié :

| Paramètre                    | Défaut                | Description                                                            |
| ---------------------------- | --------------------- | ---------------------------------------------------------------------- |
| Clé API AbuseIPDB            | —                     | Réputation des IP                                                      |
| Clé API VirusTotal           | —                     | Réputation des hashes                                                  |
| Analyse automatique          | activée               | VirusTotal dès l'ouverture de la popup ; sinon via un bouton           |
| Requêtes VT par minute       | `4`                   | À augmenter avec une clé premium                                       |
| Badges de hash               | désactivé             | Score VirusTotal à côté des hashes des sites autorisés                 |
| Clé abuse.ch                 | —                     | MalwareBazaar                                                          |
| GreyNoise / OTX              | activés               | Clés facultatives                                                      |
| Indicateurs connus           | —                     | Jamais analysés (voir ci-dessus)                                       |
| Copie défangée               | activée               | `hxxp`, `[.]` à la copie et dans le résumé de ticket                   |
| Détection automatique        | activée               | Badges sur toutes les colonnes dont les valeurs sont des IP            |
| Toutes les IP                | désactivé             | Badges aussi sur les IP au milieu d'un texte                           |
| Champs exclus                | —                     | Avec la détection ou toutes les IP : colonnes jamais enrichies         |
| Champs à analyser            | `o365_audit_ClientIP` | Sans la détection : seules colonnes enrichies                          |
| Seuil d'alerte               | `75` %                | Surlignage des lignes et compteur sur l'icône ; `0` pour désactiver    |
| Réserve de quota             | `50`                  | Requêtes AbuseIPDB gardées pour la recherche manuelle                  |
| Durée du cache               | `24` h                | IP et hashes ; `0` pour désactiver                                     |
| Historique des signalements  | `90` j                | Fenêtre `maxAgeInDays` d'AbuseIPDB                                     |

Les listes de champs se séparent par des virgules ; la casse est ignorée.

**Détection automatique** : une colonne (ou un champ de la vue détaillée) est
retenue quand toutes ses valeurs non vides sont exactement une adresse IP ; les
cellules vides des agrégations sont ignorées. Une IP au milieu d'un texte
(colonne `message`, `logdesc`…) ne compte pas, et les métadonnées internes de
Graylog (`gl2_*`, comme `gl2_remote_ip`) sont toujours exclues. Chaque IP
publique détectée consomme une requête : la réserve de quota s'applique.

**Toutes les IP** : chaque colonne et chaque champ (sauf exclus et `gl2_*`) est
analysé, et chaque IP trouvée reçoit son propre badge, préfixé de l'adresse
quand une cellule en contient plusieurs. La détection automatique est alors
englobée. À réserver aux recherches ciblées : une page de messages peut
contenir beaucoup d'IP, et chacune consomme une requête.

**Champs à analyser** : quand la détection et « Toutes les IP » sont
désactivées, seules ces colonnes sont enrichies (première IP de la cellule, y
compris entourée d'autre texte).

**Tester la clé** effectue une vraie requête (elle compte dans le quota) et
affiche le quota restant.

Le plan gratuit AbuseIPDB autorise **1 000 requêtes par jour**, réinitialisées
à 00:00 UTC. L'onglet Paramètres distingue :

- **les requêtes faites par l'extension** dans ce navigateur, comptées jour par
  jour (seules les requêtes acceptées par AbuseIPDB sont comptées ; les
  résultats servis depuis le cache ne consomment rien) ;
- **le quota restant du compte**, lu dans les en-têtes de réponse d'AbuseIPDB —
  il inclut donc l'usage de la même clé par d'autres outils.

Quand le quota restant descend à la **réserve**, les recherches automatiques
(badges, liste de la popup) s'arrêtent et affichent un badge gris `quota` ; la
recherche manuelle et le menu contextuel restent disponibles jusqu'à
l'épuisement du quota. Le bouton ↻ relance les recherches en échec.

## Utilisation

1. Ouvrez une alerte EDR, une recherche SIEM, un e-mail… puis cliquez sur
   l'icône **Vigie** : hashes, domaines, URL et IP de la page sont listés,
   les plus dangereux en premier.
2. Cliquez sur un indicateur pour le détail et les autres sources ; 🔗 copie
   le lien du rapport (VirusTotal, ou AbuseIPDB pour une IP), ↗ l'ouvre.
   **Liens VT** copie les liens de toute une section, **Copier** les valeurs
   (défangées si la case est cochée), **CSV** télécharge les résultats.
3. **Copier pour le ticket** place le résumé complet dans le presse-papiers.
4. Le bouton ↻ relance l'analyse après un changement de page ou de recherche.
5. Sur un site autorisé, les badges apparaissent à côté des IP, y compris
   après un rafraîchissement ; les lignes au-dessus du seuil d'alerte sont
   surlignées en rouge.
6. Partout ailleurs : sélectionnez une IP, un hash, un domaine ou une URL,
   clic droit →
   **Analyser « … » avec Vigie**. Sur les navigateurs qui ne permettent pas
   d'ouvrir la popup par programme, le rapport VirusTotal ou AbuseIPDB s'ouvre
   dans un nouvel onglet.

## Développement

Prérequis : Node.js 20+.

```bash
npm install
npm run build            # dist/firefox et dist/chrome
npm test                 # tests unitaires (node:test)
npm run lint             # vérification syntaxe + web-ext lint (Firefox)
npm run package          # archives .zip dans artifacts/
npm run start:firefox    # lance Firefox avec l'extension chargée
npm run start:chrome     # lance Chromium avec l'extension chargée
```

### Structure

```
├── manifests/
│   ├── base.json          # champs communs
│   ├── firefox.json       # Manifest V2 (background scripts, gecko id)
│   └── chrome.json        # Manifest V3 (service worker, host_permissions)
├── scripts/
│   ├── build.mjs          # src/ + manifest fusionné → dist/<navigateur>/
│   └── check.mjs          # vérification de syntaxe JavaScript
├── test/                  # tests unitaires des modules partagés
└── src/
    ├── background/        # requêtes AbuseIPDB, ipwho.is, VirusTotal, MalwareBazaar, GreyNoise, OTX ; cache, quotas, sites, menu contextuel
    ├── content/           # badges d'IP et de hash, alertes (sites autorisés)
    ├── popup/             # extraction des indicateurs de la page, interface, résumé de ticket, export
    ├── options/           # page de paramètres
    ├── shared/            # compatibilité browser/chrome, IP, indicateurs (ioc.js), indicateurs connus (known.js), paramètres, sites, panneau partagé
    └── icons/
```

Le content script n'est pas déclaré dans le manifest : le background
l'enregistre (`scripting.registerContentScripts`) sur les seuls sites
autorisés, à partir des permissions d'hôte optionnelles accordées.

Le code source est unique : `src/shared/api.js` expose `ext`, qui pointe vers
`browser` (Firefox) ou `chrome` (Chromium). La version est définie une seule
fois, dans `package.json`, et injectée dans chaque manifest au build.

### Publier une version

1. Mettez à jour `version` dans `package.json` et le [CHANGELOG](CHANGELOG.md).
2. Committez, puis créez et poussez un tag :
   ```bash
   git tag v1.2.0 && git push origin v1.2.0
   ```
3. La CI publie une Release GitHub avec les archives Firefox et Chrome.

## Confidentialité

- Une page n'est lue que lorsque vous ouvrez la popup dessus, ou en continu
  sur les seuls sites autorisés pour les badges. Les champs mot de passe ne
  sont jamais lus.
- Seuls les **indicateurs** extraits sont envoyés : les IP **publiques** à
  [AbuseIPDB](https://www.abuseipdb.com) (réputation) et
  [ipwho.is](https://ipwho.is) (ville / région), les hashes, domaines et URL à
  [VirusTotal](https://www.virustotal.com) (rapport existant ; aucun fichier
  ni aucune URL n'est jamais soumis pour analyse), et à la demande à
  [MalwareBazaar](https://bazaar.abuse.ch), [GreyNoise](https://www.greynoise.io)
  et [AlienVault OTX](https://otx.alienvault.com). Les indicateurs connus ne
  sont jamais envoyés.
- Les clés API et le cache restent dans le stockage local du navigateur ;
  aucune autre donnée de la page ne quitte la machine.
- Détails : [politique de confidentialité](PRIVACY.md).
- Les captures d'écran de ce dépôt utilisent des adresses de documentation
  (RFC 5737 / RFC 3849) et des données fictives.

## Licence

[MIT](LICENSE)
