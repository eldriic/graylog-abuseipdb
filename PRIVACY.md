# Politique de confidentialité

*Dernière mise à jour : 17 décembre 2026*

**Vigie – Assistant d'analyse SOC** (« l'extension », anciennement Graylog
AbuseIPDB Lookup) est un projet open source publié sous licence MIT. Elle ne
contient ni publicité, ni outil d'analyse d'audience, ni télémétrie. Aucune
donnée n'est envoyée au développeur.

## Données traitées

L'extension lit une page dans deux cas seulement :

- **quand l'utilisateur ouvre la popup** sur cette page (permission
  `activeTab`, accordée par ce clic et pour cet onglet uniquement) : elle lit
  le texte visible de la page et de ses cadres, ainsi que les attributs
  `title` / `aria-label` et la valeur des champs de saisie — **jamais les
  champs mot de passe** — pour y repérer les hashes (MD5, SHA-1, SHA-256), les
  URL, les domaines et les adresses IP (ainsi que les liens de la zone de contenu) ;
- **sur les sites que l'utilisateur a explicitement autorisés** pour les
  badges : elle cherche, dans les tableaux et la vue détaillée, les champs dont
  les valeurs sont des adresses IP (ou les champs listés, ou toutes les IP du
  texte selon les paramètres).

Le texte de la page n'est ni conservé ni transmis : seuls les **indicateurs**
extraits (hashes et IP publiques), ou saisis / sélectionnés par l'utilisateur,
sont envoyés aux services suivants :

| Service | Données envoyées | Finalité | Politique de confidentialité |
| ------- | ---------------- | -------- | ---------------------------- |
| [AbuseIPDB](https://www.abuseipdb.com) | Adresse IP + clé API de l'utilisateur | Score de réputation, signalements, ISP, pays | [abuseipdb.com/privacy-policy](https://www.abuseipdb.com/privacy-policy) |
| [ipwho.is](https://ipwho.is) | Adresse IP | Ville et région | [ipwho.is](https://ipwho.is) |
| [VirusTotal](https://www.virustotal.com) | Hash, domaine ou URL + clé API de l'utilisateur | Rapport d'analyse existant (détections, nom, catégories) | [Google Privacy Policy](https://policies.google.com/privacy) |
| [MalwareBazaar](https://bazaar.abuse.ch) (abuse.ch) | Hash + clé abuse.ch de l'utilisateur, à l'ouverture du détail | Échantillon de malware connu | [abuse.ch/privacy](https://abuse.ch/privacy/) |
| [GreyNoise](https://www.greynoise.io) | Adresse IP (+ clé facultative), à l'ouverture du détail | Scanner d'Internet ou service légitime | [greynoise.io/privacy](https://www.greynoise.io/privacy) |
| [AlienVault OTX](https://otx.alienvault.com) (LevelBlue) | Indicateur (+ clé facultative), à l'ouverture du détail | Pulses de threat intelligence | [levelblue.com/legal/privacy](https://levelblue.com/legal/privacy) |

Aucun fichier ni aucune URL n'est jamais soumis pour analyse : seul le rapport
existant d'un indicateur est consulté. Les indicateurs que l'utilisateur a
déclarés comme connus ne sont jamais envoyés. Les adresses IP privées ou réservées (RFC 1918, CGNAT,
loopback, link-local, ULA, multicast, plages de documentation) ne sont
**jamais** envoyées.

Ces requêtes sont faites directement depuis le navigateur de l'utilisateur
vers ces services, sans intermédiaire.

## Données stockées

Les données suivantes sont conservées **uniquement dans le stockage local du
navigateur** (`storage.local`) et ne quittent jamais la machine :

- les clés API (AbuseIPDB, VirusTotal, abuse.ch, GreyNoise, OTX), la liste
  des indicateurs connus et les paramètres de l'extension ;
- le cache des résultats (24 h par défaut, désactivable, vidable depuis les
  paramètres) ;
- un compteur du nombre de requêtes par jour et par service (30 derniers
  jours).

Toutes ces données sont supprimées lors de la désinstallation de
l'extension.

## Partage

Aucune donnée n'est vendue, partagée ni transmise à un tiers autre que les
services listés ci-dessus.

## Contact

Pour toute question : ouvrez un ticket sur
[github.com/eldriic/graylog-abuseipdb/issues](https://github.com/eldriic/graylog-abuseipdb/issues).

---

# Privacy Policy (English)

*Last updated: December 17, 2026*

**Vigie – Assistant d'analyse SOC** ("the extension", formerly Graylog
AbuseIPDB Lookup) is open-source software released under the MIT license. It
contains no ads, no analytics and no telemetry. No data is ever sent to the
developer.

## Data processed

The extension reads a page in two cases only:

- **when the user opens the popup** on that page (`activeTab` permission,
  granted by that click for that tab only): it reads the visible text of the
  page and its frames, plus `title` / `aria-label` attributes and input values
  — **never password fields** — to find file hashes (MD5, SHA-1, SHA-256), URLs,
  domains and IP addresses (plus the links of the content area);
- **on the sites the user explicitly authorized** for inline badges: it looks,
  in tables and message details, for the fields whose values are IP addresses
  (or the listed fields, or every IP of the text, depending on the settings).

The page text is neither stored nor transmitted: only the extracted
**indicators** (hashes and public IPs), or those entered / selected by the
user, are sent to the following services:

| Service | Data sent | Purpose | Privacy policy |
| ------- | --------- | ------- | -------------- |
| [AbuseIPDB](https://www.abuseipdb.com) | IP address + the user's API key | Reputation score, reports, ISP, country | [abuseipdb.com/privacy-policy](https://www.abuseipdb.com/privacy-policy) |
| [ipwho.is](https://ipwho.is) | IP address | City and region | [ipwho.is](https://ipwho.is) |
| [VirusTotal](https://www.virustotal.com) | File hash, domain or URL + the user's API key | Existing analysis report (detections, name, categories) | [Google Privacy Policy](https://policies.google.com/privacy) |
| [MalwareBazaar](https://bazaar.abuse.ch) (abuse.ch) | Hash + the user's abuse.ch key, when details are opened | Known malware sample | [abuse.ch/privacy](https://abuse.ch/privacy/) |
| [GreyNoise](https://www.greynoise.io) | IP address (+ optional key), when details are opened | Internet scanner or known benign service | [greynoise.io/privacy](https://www.greynoise.io/privacy) |
| [AlienVault OTX](https://otx.alienvault.com) (LevelBlue) | Indicator (+ optional key), when details are opened | Threat intelligence pulses | [levelblue.com/legal/privacy](https://levelblue.com/legal/privacy) |

No file or URL is ever submitted for analysis: only the existing report of an
indicator is fetched. Indicators the user marked as known are never sent. Private and reserved addresses (RFC 1918, CGNAT, loopback,
link-local, ULA, multicast, documentation ranges) are **never** sent.

Requests go directly from the user's browser to these services.

## Data stored

The following is kept **only in the browser's local storage**
(`storage.local`) and never leaves the device:

- the API keys (AbuseIPDB, VirusTotal, abuse.ch, GreyNoise, OTX), the list of
  known indicators and the extension settings;
- a cache of lookup results (24 h by default, can be disabled or cleared);
- a per-day, per-service request count (last 30 days).

All of it is deleted when the extension is removed.

## Sharing

No data is sold, shared or transferred to any third party other than the
services listed above.

## Contact

Questions: open an issue at
[github.com/eldriic/graylog-abuseipdb/issues](https://github.com/eldriic/graylog-abuseipdb/issues).
