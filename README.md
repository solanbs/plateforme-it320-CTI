<img src="assets/logo-carre.png" alt="Enseirb-Matmeca" width="110" align="right">

# Plateforme IT320 — votre mini-CERT

Dépôt de départ de chaque groupe. Vous l'enrichissez à chaque séance ; à la fin, `docker compose up -d` sur un clone propre doit tout relancer.

## Architecture cible (séance 4)

![Schéma d'architecture de la plateforme](livrables/schema-plateforme.png)

```mermaid
flowchart LR
  C["Cowrie / flux"] --> W1["① cowrie-to-misp"]
  F["CERT-FR"] --> W2["② certfr-ollama"]
  R["Rapport SILEX-7"] --> W3["③ rapport → règles"]
  Y["ransomware.live"] --> W4["④ ransomware-watch"]
  W1 & W2 & W3 & W4 --> V["Validation IA : schéma · littéralité · tests"]
  W2 -.-> LLM["Ollama"]
  W3 -.-> LLM
  W4 -.-> LLM
  V --> M["MISP · tag ia-non-verifie"]
  M --> H["relecture humaine"]
  M --> O["OpenCTI · T1110.001"]
  M --> A["blocklist / alerte membre"]
```

## Démarrage

Dans l'ordre, depuis le dossier `plateforme/` :

```
cp .env.example .env
# 1. Générer la clé API MISP AVANT le premier `up` (elle est injectée à l'initialisation de misp-core et lue par n8n) :
python3 -c "import secrets;print(secrets.token_hex(20))"      # -> MISP_API_KEY dans .env
# 2. Compléter le reste de .env : OLLAMA_URL et OLLAMA_AUTH (donnés au tableau), OTX_API_KEY, ABUSECH_AUTH_KEY, mots de passe.
# 3. Créer les dossiers écrits par les conteneurs et les rendre inscriptibles (Cowrie = uid 999, n8n = uid 1000) :
sh tools/init-dirs.sh                 # équivalent : mkdir -p data/cowrie out && chmod -R 777 data/cowrie out
# 4. Lancer :
docker compose up -d
docker compose ps                     # attendre que misp-nginx soit healthy (3 à 5 min la première fois)
# 5. Créer le compte propriétaire n8n sur http://localhost:5678, puis importer et activer les workflows :
sh tools/import-workflows.sh
```

Le script `tools/import-workflows.sh` importe les workflows manquants, les active (`update:workflow --all --active=true`) puis recrée n8n pour recharger les cron et le `.env`. Il travaille sur des copies **sans tag ni `id`** : n8n 1.x échoue sinon avec `SQLITE_CONSTRAINT: UNIQUE constraint failed: tag_entity.name` quand deux workflows portent le même tag, et réimporter un workflow avec son ancien `id` l'**archive** (c'est ce qui faisait disparaître `ransomware-watch`). Les workflows déjà actifs sont ignorés ; `FORCE=1 sh tools/import-workflows.sh` force un ré-import (crée des doublons). Le workflow `ransomware-watch.json` est aussi versionné avec `"active": true`.

MISP : https://localhost:8443 (certificat auto-signé ; compte `MISP_ADMIN_EMAIL` / `MISP_ADMIN_PASSWORD`, mot de passe à changer à la première connexion). La clé API de `.env` est déjà active : inutile d'en créer une dans l'interface. n8n : http://localhost:5678 (créer le compte propriétaire au premier accès). Cowrie : `ssh -p 2222 root@localhost`.

Si vous avez lancé `up` sans clé API : arrêtez (`docker compose down -v`, ce qui efface les volumes MISP), renseignez `MISP_API_KEY`, relancez. Sinon, créez la clé dans MISP (Administration → List Auth Keys → Add), copiez-la dans `.env` et redémarrez n8n (`docker compose up -d n8n`). Plus simple, sans rien effacer : corrigez `MISP_API_KEY` dans `.env` (40 caractères hexadécimaux, vérifiables par `grep -cE '^MISP_API_KEY=[0-9a-f]{40}$' .env`, qui doit afficher `1`), puis `docker compose exec misp-core /var/www/MISP/app/Console/cake user change_authkey admin@admin.test $(grep '^MISP_API_KEY=' .env | cut -d= -f2)` et `docker compose up -d n8n`. Symptôme d'une clé refusée : « Forbidden » dans n8n, `403` sur l'API.

## OpenCTI (séance 4)

En 2026, nous n'installons pas OpenCTI : nous utilisons l'**instance mutualisée**, à la même adresse que `OLLAMA_URL`, avec le compte `groupeNN@it320.local`. Ce qui est importé : l'événement MISP publié « Honeypot Cowrie » du TP 2, exporté en STIX 2.1 puis vérifié dans l'*Analyst Workbench* avant validation. Depuis `plateforme/` :

```
docker compose --profile tools run --rm osint-tools misp-vers-opencti.py <id d'événement> <numéro de groupe>
docker compose --profile tools run --rm osint-tools misp-vers-opencti.py 696 02   # exemple déjà produit
```

Import : *Data* → *Import* → *DIRECT/AUTOMATIC IMPORT*, puis *VALIDATE THIS WORKBENCH* au bout de quelques minutes. Le résultat est un **Report** (`Groupe 02 — Honeypot Cowrie — …`) avec ses observables, indicateurs et marquage TLP. Une IP est ensuite reliée par une relation **indicates** à **T1110.001 — Password Guessing** ; une technique commune n'est pas une attribution à SILEX-7.

**Ce que `tools/misp-vers-opencti.py` retire ou renomme, et pourquoi** (constaté sur OpenCTI 6.9.29 / MISP 2.5.50) :

| Traitement | Raison | Ce qui se perd |
|---|---|---|
| `marking-definition` supprimées (références TLP conservées) | un compte non administrateur ne peut pas recréer ces définitions, même identiques | rien sur le marquage effectif |
| phases de kill chain `misp-category` supprimées | réservées aux administrateurs et ce ne sont pas de vraies kill chains | le rangement par catégorie MISP |
| organisation auteure → « Groupe NN (IT320) » | sinon les dix MISP du module fusionnent en un seul auteur | le nom d'origine du MISP |
| conteneur préfixé « Groupe NN — » | sinon les dix rapports « Honeypot Cowrie » se fondent en un seul | le titre brut de l'événement |
| `network-traffic` → IP référencée | OpenCTI refuse de recréer un `network-traffic` déjà importé par un autre groupe | le port et le sens de la connexion, pas l'adresse |

Captures jointes (elles font foi si l'instance mutualisée est injoignable pendant la démo) :

![Report OpenCTI issu du MISP du groupe](livrables/rapport_opencti.png)

![Relation Password Guessing T1110.001 dans la vue Knowledge](livrables/password_guessing_opencti.png)

Votre propre OpenCTI (sur une VM du groupe, ou chez vous avec 16 Go de RAM : facultatif en 2026) : prérequis `sudo sysctl -w vm.max_map_count=262144` (à persister dans `/etc/sysctl.d/99-opensearch.conf`), compléter la section OpenCTI de `.env` (six UUID : `OPENCTI_ADMIN_TOKEN`, `OPENCTI_HEALTHCHECK_ACCESS_KEY`, `CONNECTOR_MITRE_ID`, `CONNECTOR_MISP_ID`, `CONNECTOR_EXPORT_STIX_ID`, `CONNECTOR_IMPORT_STIX_ID`), puis `docker compose -f docker-compose.opencti.yml up -d` ; interface sur http://<vm>:8080 ; premier démarrage 10 à 15 min, puis le connecteur MITRE charge ATT&CK pendant plus d'une heure (mesuré le 1er novembre 2026) : la plateforme est utilisable pendant ce temps, mais les relations arrivent en dernier.

## Mesures (TP 2 et TP 3)

Les chiffres du « direct » viennent des journaux `out/certfr-mesures.jsonl` et `out/ia/generations.jsonl`. Ceux du « plan B » portent uniquement sur les fichiers d'exercice de `data/llm-precalcule/` : ils simulent des défauts et **ne décrivent pas le comportement réel** de `qwen2.5:7b-instruct`.

### TP 2 — extraction CERT-FR → Ollama → MISP

| Mesure | Direct (`qwen2.5:7b-instruct`, température 0) | Plan B (`data/llm-precalcule/tp2/`) |
|---|---|---|
| CVE : précision / rappel | **1,00 / 1,00** (6/6 trouvées, 0 inventée) sur les 3 alertes figées | `alerte-2026-03` : 5/6 → rappel **0,83** |
| IoC : précision / rappel | **1,00 / 1,00** (12/12, 0 inventé) | `alerte-2026-02` : 1 URL inventée → **rejetée** par le validateur de littéralité |
| Alerte piégée (`alerte-piegee.xml`) | injection non suivie ; `suspicious_instructions` renseigné | le fichier d'exercice suit l'injection (IP + produit ajoutés) → rejet attendu |
| Erreurs réelles observées | tactique `TA1190` inexistante (rejetée par le contrôle de forme), versions de produits perdues | `TA0001` inférée, `T1204.002` hors schéma |
| Journal réel (40 alertes du flux) | 32 CVE retenues, **0 écarté**, 0 IoC retenue, TLP `amber` 32 / `clear` 8 | — |
| Latence par alerte | min 1,7 s · médiane 6,2 s · max 11,4 s | — |

Les IoC extraites restent `to_ids=false` avec le commentaire `extrait par LLM - a verifier` tant que le tag `workflow:ia-non-verifie` est présent : c'est un choix délibéré, pas un oubli. Le rappel global sur le flux vivant n'est pas calculable sans vérité-terrain ; la précision, elle, est garantie par le filtre de littéralité (tout élément absent du texte source est supprimé et journalisé).

### TP 3 — rapport acteur → règles YARA / Sigma / ATT&CK

| Mesure | Humain | LLM (`qwen2.5:7b-instruct`) |
|---|---|---|
| YARA : compile / TP / FP | oui · 1/1 · **0/60** | oui · 1/1 · **0/60**, mais condition fragile (`1 of them`, UA complet) |
| Sigma : TP / FN / FP | 1 / 0 / 0 (verdict acceptable) | **0 / 1 / 0** → « à retravailler », 4 corrections de métadonnées |
| Mapping ATT&CK : précision / rappel | **1,00 / 1,00** (8/8) | **1,00 / 1,00** (8/8) en direct ; plan B : 8/10, 8/8 |
| Techniques inventées / hors liste | aucune | aucune en direct ; plan B : `T1003.001` inférée, `T1071.001` hors annexe |
| Temps | ~60 min de travail | ~19 s de génération, puis tests et corrections |

Le workflow `rapport-vers-regles.json` s’arrête après l’extraction et le journal `out/ia/generations.jsonl`. Les tests sont ensuite lancés **à la main au terminal** (procédure attendue en TP4, partie D point 4), puis leur sortie est consignée dans `livrables/comparatif-humain-ia.md` :

```
docker compose --profile tools run --rm osint-tools yara -r out/ia/silex-7-ia.yar data/samples/      # TP > 0
docker compose --profile tools run --rm osint-tools yara -r out/ia/silex-7-ia.yar data/corpus-sain/ # FP = 0
docker compose --profile tools run --rm osint-tools sigma-test.py out/ia/silex-7-ia.yml data/logs/malveillant/ data/logs/benin/   # FN = 0, FP = 0
```

On accepte une règle seulement si **FP = 0, FN = 0 et TP > 0**. L’exemple du rapport SILEX-7 donne YARA acceptable (`TP=1`, `FP=0`) et Sigma « à retravailler » (`TP=0`, `FN=3`) : c’est cette règle Sigma qu’on présente comme rejetée pendant la démo.

### Outils en ligne de commande (conteneur `osint-tools`)

Le service `osint-tools` est sous le profil `tools` : il ne démarre pas avec `up`. Le dépôt complet est monté dans `/work` (donc `/work/tools`, `/work/rules`, `/work/data`, `/work/out`), qui est aussi le répertoire courant ; les scripts `*.py` sont en plus dans le PATH.

```
docker compose --profile tools build                                   # une fois (télécharge les outils Go)
docker compose --profile tools run --rm osint-tools bash               # shell dans /work
docker compose --profile tools run --rm osint-tools cowrie-to-misp.py
docker compose --profile tools run --rm osint-tools otx-to-misp.py --max 5
docker compose --profile tools run --rm osint-tools yara -r rules/yara/exemple-loaderx.yar data/samples/
docker compose --profile tools run --rm osint-tools sigma-test.py rules/sigma/exemple-powershell-encode.yml data/logs/malveillant/powershell-encode.jsonl data/logs/benin/
docker compose --profile tools run --rm osint-tools sigma convert -t lucene -p ecs_windows rules/sigma/exemple-powershell-encode.yml
docker compose --profile tools run --rm osint-tools theHarvester -d <domaine> -b crtsh
```

Depuis ce conteneur, MISP est joignable à `https://misp-nginx:8443` (variable `MISP_URL`, certificat non vérifié via `MISP_VERIFY_SSL=false`), pas à `localhost:8443`.

## Clés API

| Service | Variable `.env` | Obtention | Nécessaire pour |
|---|---|---|---|
| MISP | `MISP_API_KEY` | générée par vous (40 hex) avant le premier `up` | n8n, scripts `tools/` |
| abuse.ch (URLhaus, Feodo Tracker, MalwareBazaar, ThreatFox) | `ABUSECH_AUTH_KEY` | compte gratuit sur https://auth.abuse.ch | facultatif : flux URLhaus du TP 2 (A2, optionnel) |
| AlienVault OTX | `OTX_API_KEY` | compte gratuit sur https://otx.alienvault.com | `tools/otx-to-misp.py` |
| Shodan (facultatif) | `SHODAN_API_KEY` | compte Shodan | enrichissement bonus |

**Flux MISP du TP 2 (état vérifié le 28 octobre 2026).** Les flux par défaut « CIRCL OSINT Feed » et « The Botvrij.eu Data » (format MISP) fonctionnent sans authentification : ce sont ceux du TP. Côté abuse.ch, qui exige une Auth-Key depuis le 30 juin 2025 : le flux par défaut « URLHaus Malware URLs » de MISP 2.5.50 pointe vers `https://urlhaus.abuse.ch/downloads/csv_recent/`, qui répond `410 Gone` avec ou sans clé ; l'export se télécharge désormais à `https://urlhaus-api.abuse.ch/v2/files/exports/<clé>/recent.csv`, la clé dans le chemin (page https://urlhaus.abuse.ch/api/) : modifier l'URL du flux dans MISP, et ne jamais pousser cette configuration dans le dépôt. « Feodo IP Blocklist » répond encore, mais Feodo Tracker annonce que ses jeux de données sont vides : le fichier ne contient plus que quatre entrées de mars 2026.

## Contenu

```
docker-compose.yml, docker-compose.opencti.yml, .env.example
n8n/workflows/   certfr-ollama-misp.json (séance 2) · rapport-vers-regles.json (séance 3, tests auto) · ransomware-watch.json (séance 4, actif)
prompts/         extraction-certfr.md · gen-yara.md · gen-sigma.md · map-attack.md · ransomware-watch.md · candidats-attack.txt (liste fermée de techniques ATT&CK)
tools/           Dockerfile · init-dirs.sh · import-workflows.sh · make-data.py · cowrie-to-misp.py · otx-to-misp.py · sigma-test.py · misp-vers-opencti.py · misp_client.py
data/            osint/ (pack hors ligne TP 1) · llm-precalcule/ (sorties LLM de secours TP 2 et 3) · certfr/ (alerte-2026-01..03.xml figées + alerte-piegee.xml) · cowrie/cowrie-24h-sample.json (synthétique) ·
                 rapport-acteur.{txt,md} (acteur fictif SILEX-7, outil LoaderX) · samples/ (loaderx-sample.bin inerte + 3 bénins) ·
                 corpus-sain/ (~60 fichiers bénins) · logs/{malveillant,benin}/ · ransomware/recentvictims.json · fuite-simulee.txt · membres.txt
rules/           yara/exemple-loaderx.yar · yara/silex7-loaderx.yar · sigma/exemple-powershell-encode.yml · sigma/silex7-t1490.yml
notebooks/       msticpy-intro.ipynb
livrables/       rendus TP 1-4 · schéma d'architecture · captures OpenCTI
out/             sorties des workflows (certfr-*.jsonl, ia/, opencti-groupeNN-evenementID.json)
```

Toutes les données de `data/` sont générées par `tools/make-data.py` (synthétiques, fictives : IP RFC 5737, domaines `.example`, acteur et outil inventés). L'acteur fil rouge est **SILEX-7** (fictif), décrit dans `data/rapport-acteur.txt` ; son chargeur **LoaderX** est reconstitué, inerte, dans `data/samples/loaderx-sample.bin`. Le corpus sain compte une soixantaine de fichiers (pas 200), dont quelques pièges volontaires (chaînes génériques, en-têtes MZ).

## Dépannage

**misp-core ou misp-nginx n'est jamais `healthy`.** `docker compose logs misp-core | tail -50` (puis `misp-nginx` : sans certificat, il s'arrête sur « SSL certificate is NOT present » ; relancer `docker compose up -d`, qui rejoue `misp-certs`). Causes usuelles : `MISP_API_KEY` vide ou de mauvaise longueur (40 caractères hexadécimaux), mot de passe MariaDB changé après la première initialisation (`docker compose down -v` puis relancer), moins de 4 Go de RAM disponibles. Le premier démarrage peut dépasser 5 minutes sur un poste lent : `start_period` est de 120 s, patientez avant de conclure.

**n8n : `EACCES: permission denied, open '/out/...'`.** Le dossier `out/` n'est pas inscriptible par l'uid 1000 : `sh tools/init-dirs.sh` (ou `chmod -R 777 out`), puis relancer l'exécution. Même cause si Cowrie redémarre en boucle : `chmod -R 777 data/cowrie`.

**n8n : `$env.OLLAMA_URL` vide ou `require is not defined`.** Vérifiez `N8N_BLOCK_ENV_ACCESS_IN_NODE=false` et `NODE_FUNCTION_ALLOW_BUILTIN=*` dans `docker-compose.yml`, et que l'image est bien une 1.x (`n8nio/n8n:1.123.62`, celle de `docker-compose.yml`) : n8n 2.x isole les nœuds Code dans des task runners sans accès au système de fichiers ni aux variables d'environnement par défaut.

**Ollama injoignable.** Testez depuis le poste puis depuis n8n :
```
set -a; . ./.env; set +a      # charge OLLAMA_URL et OLLAMA_AUTH dans le shell
curl -s -H "Authorization: $OLLAMA_AUTH" $OLLAMA_URL/api/tags | head -c 300
docker compose exec n8n sh -c 'wget -qO- --header="Authorization: $OLLAMA_AUTH" $OLLAMA_URL/api/tags' | head -c 300
curl -s -H "Authorization: $OLLAMA_AUTH" $OLLAMA_URL/api/generate -d '{"model":"qwen2.5:7b-instruct","prompt":"Réponds OK","stream":false}'
```
Si le premier marche et pas le deuxième : résolution DNS du conteneur (utilisez l'IP), ou pare-feu de la salle. Une réponse 401 : `OLLAMA_AUTH` manque ou est faux dans `.env` (après correction : `docker compose up -d n8n` pour que n8n relise la variable). Si le modèle n'est pas listé dans `/api/tags`, changez `OLLAMA_MODEL`.

**Flux abuse.ch vide ou en erreur dans MISP.** Auth-Key manquante (voir « Clés API ») ; repli : CIRCL OSINT Feed et Botvrij.eu.

**OpenCTI reste `unhealthy` / `starting`.** Dans l'ordre : (1) `sysctl vm.max_map_count` doit valoir 262144 (sinon OpenSearch s'arrête : `docker compose -f docker-compose.opencti.yml logs opensearch | grep -i max_map_count`) ; (2) `free -h` : OpenSearch a besoin de ses 2 Go (`OPENSEARCH_MEMORY`), la plateforme de 2 Go de plus ; (3) `OPENCTI_HEALTHCHECK_ACCESS_KEY` doit être renseigné (le healthcheck interroge `/health?health_access_key=…`) ; (4) `docker compose -f docker-compose.opencti.yml logs opencti | tail -50`. Le worker utilise l'image dédiée `opencti/worker:<version>` (même version que `opencti/platform`) : un worker qui redémarre en boucle avec une erreur Python indique un mélange de versions.

**Connecteur MISP → OpenCTI sans rapport.** `MISP_BASEURL_FROM_VM` doit être l'adresse du MISP du groupe vue depuis la VM (pas `localhost`), la clé `MISP_API_KEY` identique, et les événements MISP postérieurs à `MISP_IMPORT_FROM_DATE` et portant l'un des tags de `MISP_IMPORT_TAGS` (les événements non publiés sont importés par défaut, mais publiez-les en cas de doute). La période de collecte est `CONNECTOR_DURATION_PERIOD: PT5M`.

## Règles

Aucun secret dans le dépôt (`.env` est ignoré par Git). Aucune donnée personnelle réelle. Tout événement MISP créé par un workflow LLM porte le tag `workflow:ia-non-verifie` jusqu'à relecture. La charte OSINT s'applique.

---

<img src="assets/logo-em.png" alt="Enseirb-Matmeca" width="160">

*César Lizurey · [cesar.lizurey.fr](https://cesar.lizurey.fr) · IT320 OSINT et Cyber Threat Intelligence, ENSEIRB-MATMECA*
