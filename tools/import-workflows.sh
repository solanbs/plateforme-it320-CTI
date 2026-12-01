#!/usr/bin/env bash
# Importe les workflows versionnés dans n8n et les active.
# À lancer depuis la racine du dépôt, une fois `docker compose up -d` terminé
# et le compte propriétaire n8n créé au premier accès http://localhost:5678.
set -euo pipefail

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

echo "→ Lecture des workflows déjà présents dans n8n ..."
docker compose exec -T -u node n8n n8n export:workflow --all > "$TMP/avant.json" 2>/dev/null || true

# Deux pièges n8n 1.x :
#  - le tag « IT320 » présent dans deux fichiers déclenche
#    « SQLITE_CONSTRAINT: UNIQUE constraint failed: tag_entity.name » ;
#  - un workflow ré-importé avec son ancien `id` est ARCHIVÉ au lieu d'être
#    remplacé (il disparaît alors de la liste, c'est le cas de ransomware-watch).
# On importe donc des copies sans tags ni id, et seulement si le nom manque.
python3 - "$TMP" <<'PY'
import glob
import json
import os
import sys

tmp = sys.argv[1]
brut = open(os.path.join(tmp, 'avant.json'), encoding='utf-8').read()
debut = brut.find('[')
presents = set()
if debut >= 0:
    try:
        for w in json.loads(brut[debut:]):
            if w.get('isArchived') is not True:
                presents.add(w.get('name'))
    except (ValueError, TypeError) as exc:
        print(f'  attention : export n8n illisible ({exc})')

force = os.environ.get('FORCE') == '1'
a_importer = 0
for src in sorted(glob.glob('n8n/workflows/*.json')):
    with open(src, encoding='utf-8') as fh:
        workflow = json.load(fh)
    nom = workflow.get('name', os.path.basename(src))
    if nom in presents and not force:
        print(f'  déjà actif, ignoré : {nom}')
        continue
    for cle in ('id', 'tags', 'isArchived', 'versionId', 'activeVersionId', 'versionCounter'):
        workflow.pop(cle, None)
    with open(os.path.join(tmp, os.path.basename(src)), 'w', encoding='utf-8') as fh:
        json.dump(workflow, fh, ensure_ascii=False, indent=2)
    print(f'  à importer : {nom}')
    a_importer += 1
print(f'→ {a_importer} workflow(s) à importer.')
PY

COPIES="$(find "$TMP" -maxdepth 1 -name '*.json' ! -name 'avant.json' ! -name 'apres.json' | wc -l)"
if [ "$COPIES" -gt 0 ]; then
    echo "→ Copie des workflows dans le conteneur n8n ..."
    docker compose exec -T n8n sh -c 'rm -rf /tmp/workflows-import && mkdir -p /tmp/workflows-import'
    tar -C "$TMP" -cf - --exclude='avant.json' --exclude='apres.json' . \
        | docker compose exec -T n8n tar -C /tmp/workflows-import -xf -

    echo "→ Import depuis /tmp/workflows-import ..."
    docker compose exec -T -u node n8n n8n import:workflow --separate --input=/tmp/workflows-import
else
    echo "→ Rien à importer (les 3 workflows sont déjà actifs)."
fi

# L'import désactive tous les workflows par défaut : on réactive la version importée.
echo "→ Activation des workflows importés ..."
docker compose exec -T -u node n8n n8n update:workflow --all --active=true

# `restart` ne relit pas les variables d'environnement modifiées et les cron
# importés peuvent rester planifiés dans l'ancienne instance : on recrée n8n.
echo "→ Recréation de n8n (recharge les cron et le .env) ..."
docker compose up -d --force-recreate n8n
sleep 5

echo "→ Vérification ..."
docker compose exec -T -u node n8n n8n export:workflow --all > "$TMP/apres.json" 2>/dev/null || true
python3 - "$TMP/apres.json" <<'PY'
import json
import sys

brut = open(sys.argv[1], encoding='utf-8').read()
debut = brut.find('[')
donnees = json.loads(brut[debut:]) if debut >= 0 else []
actifs = {w.get('name') for w in donnees if w.get('isArchived') is not True}
attendus = [
    'IT320 - CERT-FR -> Ollama -> MISP',
    'IT320 - Rapport acteur -> Ollama -> règles YARA / Sigma / ATT&CK',
    'ransomware-watch',
]
manquants = [nom for nom in attendus if nom not in actifs]
for nom in attendus:
    print(f"  {'OK ' if nom in actifs else 'MANQUE '}{nom}")
if manquants:
    sys.exit(f"Workflow(s) absent(s) de la liste active : {', '.join(manquants)}")
PY

docker compose ps n8n
echo "Terminé : les 3 workflows sont actifs et visibles dans n8n."
