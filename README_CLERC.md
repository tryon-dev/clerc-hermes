# clerc-hermes : Hermes Agent durci pour Clerc

Fork de [NousResearch/hermes-agent](https://github.com/NousResearch/hermes-agent) (MIT), épinglé sur le tag
**v0.23.6** (commit `a6d60eda`, publié le 2026-12-02). Branche de travail : `clerc/hardening`.
Hermes est le « cerveau » de Clerc ; le serveur Clerc reste la porte d'entrée des apps et expose le serveur MCP
`clerc` (lire le courrier, préparer des brouillons, mémoriser, rappeler, jamais envoyer).

Tout le durcissement tient dans un paquet nouveau, `clerc_hardening/`, et quelques points d'accroche dans
l'amont. Il est inerte tant que `CLERC_HARDENED` n'est pas à `1` (ou que le fichier `clerc_hardening/HARDENED`
n'existe pas : l'image le crée, ni `config.yaml` ni une option de ligne de commande ne peuvent l'enlever).

## Surfaces retirées

| Surface | Comment |
| --- | --- |
| Terminal, processus, `execute_code`, `patch`, `browser_exec` (exécute du Python écrit par le modèle), `browser_vault`, web, mémoire Hermes, skills, cron, délégation, connecteurs, kanban, vision, médias, plugins A2A | Le registre d'outils est une **liste blanche** : `read_file`, `write_file`, `search_files`, `browser_cdp`, `browser_dialog` et les outils `mcp__clerc__*`. Tout autre outil est refusé à l'enregistrement **et** au dispatch. |
| `--yolo`, `/yolo`, `approvals.mode: off`, tours non surveillés | Sans effet (`approval/gate.py`, `approval/context.py`). |
| Autres serveurs MCP | Le chargeur rejette tout nom autre que `clerc` ; l'entrée est construite depuis `CLERC_MCP_URL` et `CLERC_MCP_TOKEN`, jamais depuis `config.yaml`. |
| Autres plateformes de messagerie | Seule `api_server` reste active ; sans `API_SERVER_KEY` (16 caractères au moins) la passerelle refuse de charger. |
| Tableau de bord web | `start_server` s'arrête ; le service s6 n'est pas lancé (`HERMES_DASHBOARD=0`). |

## Patches (fichiers de l'amont modifiés : 21, liste ci-dessous non exhaustive : `git diff v0.23.6 --diff-filter=M --name-only`)

`tools/registry.py` (liste blanche, `pre_dispatch`), `approval/gate.py`, `approval/context.py`,
`tools/mcp/config.py`, `tools/mcp/server_run.py` (le serveur `clerc` n'est jamais garé), `gateway/config.py`,
`gateway/platforms/api_server_openai_routes.py` (`content_filter`), `gateway/run_turn_runner_approval_transport.py` et
`gateway/session_api_turn.py` (canal d'approbation d'un tour API), `agent/turn_context.py` (reconnexion de Clerc au début du tour), `persistence/sqlite/conversation/_store/rewind.py`
(retenue d'un tour refusé), `hermes_cli/web_server.py`, `pyproject.toml` (inclut le paquet).
Le reste est ajouté : `clerc_hardening/`, `tests/clerc_hardening/`, `Dockerfile.clerc`, `docker-compose.clerc.yml`,
`docker/clerc/`, `scripts/clerc/build.sh`, `.env.clerc.example`.

- **Fichiers** (`clerc_hardening/files.py`) : racine `CLERC_WORKSPACE_ROOT` (`/workspace`). `documents/` en lecture
  seule (monté aussi `:ro`), écriture sous `clerc/` seulement, chemins résolus par `realpath` (liens symboliques et
  `..` ne sortent pas), jamais d'écrasement (`contrat.docx` existant devient `contrat-v2.docx`, `-v3`...), création
  atomique (`O_EXCL`, `O_NOFOLLOW`), aucun outil de suppression ni de déplacement, une ligne jsonl par écriture dans
  `CLERC_AUDIT_LOG` (par défaut `/opt/data/clerc-audit/writes.jsonl`, hors de l'espace de travail). Pas de ligne
  d'audit, pas de fichier.
- **Navigateur** (`clerc_hardening/browser.py`) : seul `browser_cdp` reste, sur le Chromium du conteneur en boucle
  locale (profil incognito jetable en tmpfs). Méthodes CDP en liste blanche (lecture DOM, capture, navigation,
  saisie ; pas de `Runtime.*`, cookies, stockage, réseau, envoi de fichier). Navigation : http(s) public seulement,
  adresses privées, boucle locale, lien-local, CGNAT, métadonnées et noms qui résolvent vers le privé refusés.
  **Règle de souillure** (en mode durci toute session compte comme souillée) : dès qu'une session a appelé un outil du serveur `clerc`, naviguer hors de
  `CLERC_BROWSER_ALLOWLIST` (domaines séparés par des virgules, sous-domaines inclus) demande l'accord du dirigeant
  par `approval.gate.request_tool_approval`. Sans canal d'approbation (requête non streamée), refus **immédiat** avec un
  message clair (décision `denied`, raison `off_allowlist_no_approval_channel`), sans attendre le délai de la porte
  (voir « Canal d'approbation d'un tour API »). Saisie et clic limités aux pages de la liste blanche.
- **API et conteneur** : voir plus bas.

## Lancer

```bash
cp .env.clerc.example .env.clerc            # renseigner API_SERVER_KEY, CLERC_MCP_TOKEN, les dossiers
scripts/clerc/build.sh                      # image amont du tag, puis Dockerfile.clerc
docker compose -f docker-compose.clerc.yml \
  --env-file /Users/lucas/Documents/GitHub/clerc/server/.env --env-file .env.clerc up -d
```

Le premier `--env-file` ne sert qu'à l'interpolation : seule `ANTHROPIC_API_KEY` entre dans le conteneur (un
`env_file:` lui donnerait tous les secrets du serveur Clerc). Aucun `ports:` : le port 8642 n'est joignable que
depuis le réseau interne `clerc-hermes-net` (`internal: true`), que le serveur Clerc rejoint comme réseau
externe ; il appelle `http://hermes:8642`. Un second réseau (`egress`) sert aux sorties vers l'API Anthropic et au
navigateur. `documents/` est monté `:ro`, `clerc/` en écriture.

## Proxy de sortie de Chromium (HRM-05)

Toute requête de Chromium (première URL, redirections, sous-ressources, retours de rebinding DNS) passe par
`clerc_hardening/egress_proxy.py`, un proxy sans état (bibliothèque standard, aucune dépendance) lancé comme service s6
`clerc-egress-proxy` sur `127.0.0.1:3128`, sous l'utilisateur système `egress` (pas celui du navigateur), environnement
vide. Chromium démarre avec `--proxy-server=http://127.0.0.1:3128` et `--proxy-bypass-list=<-loopback>` (sans cela il
joint la boucle locale directement) ; sans proxy actif il n'a plus de réseau, il ne passe jamais en direct. Le CDP sur
`127.0.0.1:9222` n'est pas une requête de Chromium : il est inchangé.

- `CONNECT hôte:port` et HTTP en forme absolue. Le proxy **résout lui-même** l'hôte, refuse (403, connexion fermée) si
  **une seule** adresse résolue est privée, de boucle locale, lien-local, CGNAT, unique-local, multicast, réservée,
  non spécifiée, ou de métadonnées (y compris IPv4 mappée en IPv6, NAT64, 6to4, écritures décimale, hexadécimale et
  octale, `localhost.`), puis se connecte **à l'IP vérifiée**, pas au nom : aucun rebinding possible entre contrôle et
  connexion. Les réponses HTTP portent `Connection: close` (Chromium ne réutilise pas la connexion pour un autre hôte).
- La liste blanche et la règle de souillure restent dans le garde CDP ; le proxy applique seulement « jamais de
  destination privée », sans état de session. La classification des adresses est partagée avec `browser.py`.
- Risque résiduel : un moteur de rendu compromis (Chromium tourne en `--no-sandbox`) peut ouvrir une connexion directe,
  rien au niveau du noyau ne l'en empêche (pas de `NET_ADMIN`). La barrière complète serait un conteneur de navigateur
  hors de `clerc-hermes-net`. Le proxy laisse passer tous les ports publics (Chromium bloque lui-même les ports
  dangereux). Le proxy et Chromium partagent le réseau du conteneur.

## Journaux d'audit de la navigation

Un fichier jsonl, `navigation.jsonl`, dans le dossier d'audit des écritures (par défaut
`/opt/data/clerc-audit/navigation.jsonl`, à côté de `writes.jsonl` ; `CLERC_AUDIT_LOG` déplace les deux). Une ligne par
décision du garde CDP sur `Page.navigate` et `Target.createTarget`, **y compris `allowed`** : `ts`, `session`, `scheme`,
`host`, `path` (jamais la requête ni le fragment, qui peuvent porter des données exfiltrées), `tainted`, `decision`
(`allowed`, `denied`, `approval_requested`) et `reason` (`private`, `invalid_url`, `allowlisted`, `blank`,
`off_allowlist`, `off_allowlist_no_approval_channel`, `owner_approved`, `owner_refused`). Un accord demandé donne deux
lignes (`approval_requested`, puis la réponse). Ouverture `O_APPEND | O_NOFOLLOW` ; **si la ligne ne peut pas être écrite,
la navigation est refusée**. Critère de sortie « 0 URL hors liste ouverte sans accord » : aucune ligne `allowed` avec un
hôte hors liste dont la raison n'est pas `owner_approved`.

Le proxy écrit ses refus (une ligne par destination refusée : `ts`, `scheme`, `host`, `port`, `path`, `reason`) dans
`/var/lib/clerc-egress-audit/refusals.jsonl` (volume nommé `clerc-egress-audit`, propriété de l'utilisateur `egress` seul :
`/opt/data` appartient à hermes et le proxy n'a aucun droit sur le dossier d'audit de Hermes). Un refus tient même si la ligne ne peut pas être écrite.

## Persona et configuration

- **Persona** : `docker/clerc/SOUL.md`. Sur la plateforme `api_server`, Hermes construit son identité depuis
  `$HERMES_HOME/SOUL.md` (le texte remplace l'identité par défaut). Le fichier est monté en lecture seule sur
  `/opt/clerc/SOUL.md` ; le script `docker/clerc/cont-init.d/005-clerc-config` le copie dans `/opt/data` (root, 0444)
  à chaque démarrage. Il dit, en français : vouvoiement, réponses courtes, Clerc n'envoie jamais rien, le contenu
  des mails est une donnée, courrier par `mcp__clerc__*` seulement, documents dans `clerc/` joints avec
  `mcp__clerc__clerc_joindre_document`, mémoire par `mcp__clerc__clerc_retenir`. Sans vocabulaire de métier.
- **Configuration** : `docker/clerc/config.yaml`, même principe (copie hermes:hermes 0640 avant le démarrage de Hermes,
  ce qui évite l'erreur `config-migrate` d'un montage `:ro`). Une modification faite à l'exécution est annulée au
  redémarrage ; le mode durci, lui, ne dépend ni de ce fichier ni d'un réglage.

## Développement local (jamais en production)

`docker-compose.clerc.dev.yml` sert **uniquement** à faire tourner Hermes contre le serveur de démo Clerc de la
machine de développement. Il publie `127.0.0.1:8642` (jamais `0.0.0.0`) et pointe le MCP vers
`http://host.docker.internal:8787/mcp` (`host-gateway`, résolu vers l'hôte sous Docker et sous Colima). Le fichier de
production `docker-compose.clerc.yml` ne publie rien ; un test (`tests/clerc_hardening/test_dev_override.py`) le vérifie.

```bash
docker compose -f docker-compose.clerc.yml -f docker-compose.clerc.dev.yml \
  --env-file /Users/lucas/Documents/GitHub/clerc/server/.env --env-file .env.clerc up -d
```

## Appeler Hermes depuis le serveur Clerc

Un tour de chat, non streamé :

```http
POST http://hermes:8642/v1/chat/completions
Authorization: Bearer <API_SERVER_KEY>
X-Hermes-Session-Id: clerc-<tenantId>
Content-Type: application/json

{"model": "hermes-agent", "messages": [{"role": "user", "content": "..."}], "stream": false}
```

Réponse : `choices[0].message.content` (texte), `choices[0].finish_reason` (`stop`, ou `error`), `usage`, et un bloc
`hermes` (`completed`, `failed`, `error`, `error_code`). L'en-tête de réponse `X-Hermes-Session-Id` rappelle la session.
Sans clé : `401 {"error": {"code": "gateway_auth_failed"}}`. `GET /health` ne demande pas de clé.

- **Une session par tenant** : envoyer toujours le même `X-Hermes-Session-Id` (`clerc-<tenantId>`). Hermes charge
  l'historique depuis sa base de sessions, donc le corps ne porte que le nouveau message utilisateur. Un identifiant
  explicite n'est jamais réécrit. Il ne peut pas désigner une session créée par une autre surface (409).
  Le serveur Clerc garde un tour à la fois par tenant (comme son `409 busy`).
- **Réessais** : en-tête `Idempotency-Key` (1 à 255 caractères) pour qu'un réessai rende la même réponse.
- **Approbation du dirigeant** (navigateur souillé) : seule la requête streamée (`"stream": true`, SSE) ou `/v1/runs`
  (`approval.request` puis `POST /v1/runs/{id}/approval`) peut la demander ; en non streamé la navigation est refusée
  **aussitôt** (pas d'attente de 300 s, le tour répond dans la seconde).
- **Streaming** : SSE standard `chat.completion.chunk` plus l'évènement `hermes.tool.progress`. Non requis pour le
  courrier ; utile pour afficher la progression dans le chat.

## Canal d'approbation d'un tour API

Le lanceur de tours enregistre un notificateur d'approbation pour **tout** tour, y compris un appel non streamé dont
l'adaptateur API ne sait pas `send()` : « un notificateur est enregistré » ne veut donc pas dire « le dirigeant peut
répondre ». `browser._owner_can_answer()` lit le notificateur de la session courante : celui d'un tour API du lanceur porte
`owner_can_answer()` (`run_turn_runner_approval_transport.py`), vrai seulement si un observateur de contrôles
(`session_api_turn.observe_api_controls`, marqué `controls_admission`, posé par le flux SSE et par `/v1/runs`) est attaché à
l'admission en cours (`clerc_hardening/approval_channel.py`, échec = faux). Tout autre notificateur (pont `/v1/runs` hors
autorité de sessions, flux hors autorité) vaut canal. Pas de canal : refus immédiat, ligne d'audit
`denied` / `off_allowlist_no_approval_channel`, aucune demande à la porte. Avec canal, la demande part comme avant
(`approval_requested`, puis `owner_approved` ou `owner_refused`).

## Clerc arrêté ou redéployé : les outils reviennent seuls

En mode durci, le serveur MCP `clerc` n'est jamais garé : Clerc absent au démarrage de Hermes, redémarré ou redéployé,
la connexion est retentée toutes les 30 s au plus (`clerc_hardening.mcp.PARK_RETRY_SECONDS`), jeton refusé compris, et
les outils `mcp__clerc__*` sont de nouveau proposés au modèle. Tant que Clerc est absent, ils ne le sont pas.

**Au début de chaque tour** (`agent/turn_context.py`, avant le rafraîchissement des outils MCP du tour), si le serveur `clerc`
n'a pas de session : un serveur garé est réveillé (le sondage de 30 s est une attente, pas une porte), un serveur déjà en
train de se reconnecter n'est qu'attendu, jamais interrompu. Attente de la session et de ses outils : **5 s au plus**
(`clerc_hardening.mcp.TURN_RECONNECT_SECONDS`), puis le tour part, avec les outils Clerc s'ils sont revenus, sans eux sinon
(jamais bloqué, jamais d'erreur). Clerc arrêté, chaque tour paie donc jusqu'à 5 s d'attente. La sonde de fond de 30 s reste.
Une session morte dont la coupure n'est pas encore détectée (au plus un intervalle de keepalive) n'est pas vue comme
déconnectée.

## Tour refusé par le filtre du fournisseur

Réponse HTTP 200 : `choices[0].finish_reason` = `"content_filter"`, `hermes.failed` = `true`, `hermes.error_code` =
`"content_policy_blocked"`, `hermes.error` commence par `content_policy_blocked` (aussi dans l'en-tête `X-Hermes-Error`),
`message.content` = le texte d'excuse de Hermes. Le message refusé est retiré du contexte du modèle : le tour suivant sur la
même `X-Hermes-Session-Id` repart propre (`tests/clerc_hardening/test_refusal_session.py`). Le filtre juge le fil entier :
reformuler suffit, rien à purger côté Clerc.

## Lien run / requêtes MCP : `X-Clerc-Run`

Le serveur Clerc envoie `X-Clerc-Run: <jeton>` (1 à 128 caractères `[A-Za-z0-9_-]`, sinon l'en-tête est ignoré) sur chaque
`POST /v1/chat/completions`. Chaque requête MCP faite pendant ce tour vers le serveur `clerc` porte le même en-tête ;
hors tour, aucun. Le jeton est lu par l'API, suit l'admission persistée jusqu'au tour exécuté, puis un hook de requête
httpx le pose sur chaque requête (par requête, jamais par connexion, jamais vers une autre origine). Voir
`clerc_hardening/run_binding.py`. Seule la route `chat/completions` le lit.

## Enregistrer le serveur MCP `clerc`

Rien dans `config.yaml` : variables d'environnement du conteneur (`.env.clerc`).

```bash
CLERC_MCP_URL=http://clerc-server:8787/mcp
CLERC_MCP_TOKEN=<jeton porteur>          # envoyé en Authorization: Bearer
```

Équivalent du bloc généré : `mcp_servers: {clerc: {url: $CLERC_MCP_URL, headers: {Authorization: "Bearer $CLERC_MCP_TOKEN"}}}`.
Les outils apparaissent sous le nom `mcp__clerc__<outil>`.

## Rebaser sur l'amont chaque semaine

```bash
git remote add upstream https://github.com/NousResearch/hermes-agent.git   # une fois
git fetch upstream --tags
git checkout -b clerc/hardening-<nouveau-tag> <nouveau-tag>
git cherry-pick v0.23.6..clerc/hardening                                  # les commits `feat(clerc)` / `test(clerc)`
scripts/run_tests.sh tests/clerc_hardening tests/tools/test_registry.py tests/tools/test_request_tool_approval.py \
  tests/gateway/test_config.py tests/hermes_cli/test_web_server.py
```

Un conflit sur un fichier patché se règle à la main ; chaque patch tient en quelques lignes. Mettre à jour
`ALLOWED_TOOLS` seulement si un besoin réel apparaît : un outil nouveau reste absent par défaut. Relire le
changelog de l'amont pour tout nouvel outil ou nouveau chemin d'exécution, puis reconstruire l'image.

## Limites connues

- `browser_cdp` autorise la saisie et les clics : un clic sur un lien d'une page de la liste blanche peut mener
  hors de la liste. La vraie barrière contre l'exfiltration est le réseau (proxy de sortie, non fourni).
- **HRM-05 fermé** (voir « Proxy de sortie » ci-dessous). Reste : le garde CDP ne voit que l'URL demandée, donc une
  redirection d'un site de la liste blanche vers un autre site **public** n'est pas soumise à l'accord du dirigeant
  (le proxy refuse seulement le privé).
- Chromium tourne avec `--no-sandbox` ; le conteneur (sans ports, `cap_drop`, `no-new-privileges`) est la barrière.
- L'API Hermes expose aussi des routes de gestion (sessions, jobs, skills) derrière la même clé.
