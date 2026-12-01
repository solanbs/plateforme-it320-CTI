# Comparatif humain / IA – TP 3

Acteur fictif : SILEX-7 / LoaderX. Rapport IT320-TR-2026-03. Règles YARA et Sigma humaines : `rules/yara/silex7-loaderx.yar`, `rules/sigma/silex7-t1490.yml`.

## Tableau de comparaison

| Critère | Humain | LLM (modèle qwen2.5:7b-instruct) |
|---|---|---|
| YARA : compile sans correction | oui | oui |
| YARA : TP sur samples/ (sur 1 attendu) · FP sur corpus-sain/ (sur ~60) | 1/1 · 0/60 | 1/1 · 0/60 |
| YARA : position des chaînes dans la pyramide de la douleur | clés `Run`, version, PDB + mutex, UA suffix, section large (wide) : niveau outil/config, améliorée sans ajout de FP | mutex + UA complet : artefacts jetables ; condition `1 of them` et UA fragile |
| Sigma : compile · TP · FP · FN | oui · 1 · 0 · 0 sur `service-creation.jsonl` (1/3 sur tout le dossier, FN attendus) | YAML valide (catégorie process_creation, id nouveau, tags corrigés) mais 0 détection sur l’ensemble · 0 · 0 · 1 → « à retravailler » |
| Sigma : qualité des métadonnées | `id` UUID v4, `category: process_creation`, tags `attack.t1490` / `attack.impact`, pas de `references` remplies | logsource valide, pas de `references`, date 2023, tag `T1566.001` au lieu de `T1059.001` → 4 corrections |
| Mapping ATT&CK : précision · rappel | 8/8 · **1,00 / 1,00** | 8/8 · **1,00 / 1,00** |
| Mapping ATT&CK : techniques inventées ou hors liste | aucune | aucune |
| Temps passé | 60 min (15 + 20 + 20 + 5) | 19,2 s de génération + tests/corrections non chronométrés |

Conversion Sigma : règles converties via `sigma convert` vers `lucene` (pipeline `ecs_windows`), `splunk` (pipeline `sysmon`) et `kusto` (pipeline `sysmon`).

## Conclusion

En résumé, humain et LLM obtiennent un score identique sur le mapping ATT&CK (8 techniques, précision / rappel = 1,00). La règle YARA humaine détecte le sample sans faux positif, mais elle est quasi identique à l'exemple fourni. La règle YARA LLM compile sans correction mais montre une condition fragile (« 1 of them », User‑Agent complet). Côté Sigma, seule la règle humaine obtient le verdict « acceptable » sur la technique ciblée (vssadmin) ; la règle LLM détecte zéro événement. Les métadonnées Sigma LLM manquent de références, portent une date ancienne et attribuent le mauvais tag ATT&CK. Le véritable atout du LLM est la rapidité de génération (≈ 19 s) comparée aux ∼ 60 min de l'humain. Dans un contexte CERT, le LLM peut être utile pour produire des premières ébauches à condition impératif d'une boucle de validation stricte (tests YARA/Sigma sur corpus bénin et logs malveillants, exigence FP = 0, FN = 0, TP > 0) avant toute diffusion ou création d'attribut MISP. Sans validation automatique, on accepte des détections non vérifiées, contredisant l'objectif de fiabilité.

## Réponses aux questions de l'énoncé

**A3 — que fait le pipeline `ecs_windows` ?**  
Traduit les champs Sigma standards vers l'ECS : `Image` → `process.executable`, `CommandLine` → `process.command_line`, `ParentImage` → `process.parent.executable`, `User` → `user.name`, `EventID` → `event.code`, ajoute `event.dataset`, `ecs.version`, normalise les noms et met en minuscule.

**A4 — que ajouteriez‑vous / retireriez‑vous du mapping ATT&CK ?**  
Ajouts : `T1547.001` (persistance par clé Run), `T1003.001` (vol LSASS), `T1105` (téléchargement LoaderX).  
Retraits : aucun strict ; on peut conserver `T1021.001` (RDP) en parallèle de `T1547.001` car étapes distinctes.

**B4 — que confieriez‑vous au LLM dans un CERT, sous quelles conditions, quelle boucle de validation automatique ?**  
- Première ébauche de règles YARA/Sigma, extraction sommaire d'IoC, normalisation de métadonnées.  
- Conditions : prompt versionné (température 0, `num_ctx` limité), zéro invention hors liste, sortie JSON journalisée, test automatique obligatoire.  
- Boucle n8n : `Execute Command` → `yara -r … data/samples/` **ET** `sigma-test.py … data/logs/malveillant/ data/logs/benin/` ; `IF` verdict « acceptable » (FP = 0, FN = 0, TP > 0) **ET** compilation YARA OK → création attribut MISP ; sinon rejet et retour humain.