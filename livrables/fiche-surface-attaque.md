# Surface d'attaque exposée — PME Fictive SAS


## 1. Synthèse

PME Fictive SAS (usinage de précision, 120 salariés revendiqués, Mérignac, `pme-fictive.lizurey.fr`) expose un serveur de test oublié `dev-old` (Apache 2.4.49, index de répertoires, sauvegarde de 48 Mo) et un dépôt GitHub public contenant une clé d'API de production et un mot de passe de base : C1 et C2, critiques. Le serveur extranet expose RDP 3389 sur Windows Server 2016 (C3, haute). Risque global : critique, car C1 ou C2 peut ouvrir un accès au SI sans identifiant. Aucune action active hors bac à sable ; aucun identifiant testé.

## 2. Périmètre identifié

| Nom | IP | Services (ports) | Technologies et versions | Source | Confiance |
|----------------------------|-------------------|--------------|--------------------------------------------------|------------------------|---------------|
| `pme-fictive.lizurey.fr` | 203.0.113.10 | DNS, MX | MX `10 mail.pme-fictive.lizurey.fr`, SPF avec `include:spf.protection.outlook.com`, DMARC `p=none`, NS `registrar-fictif` | `dig`, RDAP | A1 |
| `www.pme-fictive.lizurey.fr` | 203.0.113.10 | 80, 443 | nginx 1.24.0, WordPress 6.4.2 (générateur) | crt.sh, dnsx, Shodan, site | B2 |
| `extranet.pme-fictive.lizurey.fr` | 203.0.113.10 | 443, 3389 | nginx 1.24.0, Windows Server 2016 (`EXTRANET-SRV`, RDP) | crt.sh, dnsx, Shodan, GitHub | B2 |
| `mail.pme-fictive.lizurey.fr` | 203.0.113.11 | 25, 443, 587, 993 | Postfix, Dovecot, Zimbra Web Client, nginx | dnsx, `dig MX`, Shodan | B2 |
| `autodiscover.pme-fictive.lizurey.fr` | 203.0.113.11 (CNAME `mail`) | 443 | Zimbra, hérité de `mail` | crt.sh, dnsx | A1 |
| `dev-old.pme-fictive.lizurey.fr` | 198.51.100.7 | 80, 22 | Apache 2.4.49, OpenSSH 7.6p1, `Index of /`, phpMyAdmin 4.9, archive `backup/` de 48 Mo | crt.sh, Shodan, Wayback, robots.txt | B2 |
| `vpn.pme-fictive.lizurey.fr` | — | — | NXDOMAIN ; certificat expiré le 2025-02-17 | crt.sh, dnsx | A1 |

Les trois IP appartiennent au même hébergeur (Hebergeur Fictif SAS, AS64496, Bordeaux). `www` et `extranet` partagent `203.0.113.10` : le RDP exposé sur `extranet` met aussi le site vitrine dans le même périmètre. `dev-old` est sur un autre /24 mais le même ASN : un incident chez l'hébergeur ou un défaut de segmentation touche les trois.

## 3. Constats par ordre de priorité

**C1 (critique). `dev-old` : Apache 2.4.49 et sauvegarde exposée.** Vu : `dev-old` répond en HTTP (Shodan, 2026-10-03), certificat expiré depuis 2025-07-19 ; `robots.txt` cache `/backup/`, `/admin/`, `/old-site/`, mais l'index les liste ; Wayback (2025-04-30) montre `backup/pme-fictive-site-2021.tar.gz` (48 Mo) et phpMyAdmin 4.9 ; Shodan suggère CVE-2021-41773 (7,5) et CVE-2021-42013 (9,8), non vérifiées, documentées par NVD. Risque : lecture de fichiers ou exécution de code sans authentification si la version est confirmée ; l'archive peut contenir les identifiants du site et de l'extranet. Source : [Shodan](https://www.shodan.io/host/198.51.100.7) (B2 pour la version, B3 pour les CVE suggérées), [Wayback](https://web.archive.org/web/20250430/http://dev-old.pme-fictive.lizurey.fr/) (B2), [robots.txt](https://dev-old.pme-fictive.lizurey.fr/robots.txt) (A1), [crt.sh](https://crt.sh/?q=%25.pme-fictive.lizurey.fr) (A2 pour le certificat), [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-41773) / [CVE-2021-42013](https://nvd.nist.gov/vuln/detail/CVE-2021-42013) (B2 pour la documentation). Recommandation : éteindre ou isoler `dev-old` sous 24 h, supprimer l'archive et phpMyAdmin, vérifier les journaux depuis 2025-07.

**C2 (critique). Secrets de production dans un dépôt GitHub public.** Vu : le dépôt [outils-extranet](https://github.com/pme-fictive/outils-extranet) expose `API_KEY = "pmf_live_…"`, `DB_PASSWORD = "Export2023!"`, `DB_HOST = 10.20.0.15` et `rdp_host = extranet…:3389` ; la clé est présente du commit initial (2025-02-07) au dernier (2026-06-03). Risque : appels frauduleux à l'API d'import, réutilisation du mot de passe de base et cartographie du SI. Source : [export_erp.py](https://github.com/pme-fictive/outils-extranet/blob/main/export_erp.py), [config.example.ini](https://github.com/pme-fictive/outils-extranet/blob/main/config.example.ini), [commits](https://github.com/pme-fictive/outils-extranet/commits/main) (A1 pour la présence). Recommandation : révoquer la clé et changer le mot de passe sous 24 h, auditer l'API depuis 2025-02, purger l'historique Git, activer le secret scanning. Ne pas tester.

**C3 (haute). RDP exposé sur l'extranet.** Vu : 3389/tcp sur 203.0.113.10, `EXTRANET-SRV`, Windows Server 2016 (Shodan, 2026-10-14) ; la même IP sert `www` et `extranet`. Risque : accès initial par force brute ou réutilisation des identifiants fuités (C4) ; la compromission expose aussi le site. Source : [Shodan](https://www.shodan.io/host/203.0.113.10) (B2), `dnsx` (A1), [config.example.ini](https://github.com/pme-fictive/outils-extranet/blob/main/config.example.ini) (A1). Recommandation : fermer 3389 depuis Internet sous 48 h, VPN + MFA, NLA, verrouillage de compte, migration de Windows Server 2016 (fin de support en janvier 2027).

**C4 (haute). Deux comptes dans une fuite, dont le responsable informatique.** Vu : `m.d***@pme-fictive.lizurey.fr` et `t.l***@pme-fictive.lizurey.fr` apparaissent dans une fuite d'origine inconnue avec un SHA1 non salé ; l'archive 2022 mentionne aussi l'ancien responsable `p.m***@`, remplacé en 2024. La fuite est d'origine inconnue (F3), la présence est certaine (A1). Risque : SHA1 cassable ; réutilisation possible sur Zimbra, l'extranet ou le RDP. Source : [Have I Been Pwned](https://haveibeenpwned.com/) (F3/A1), [Wayback](https://web.archive.org/web/20220510/https://www.pme-fictive.lizurey.fr/equipe.html) (B2), [page équipe](https://www.pme-fictive.lizurey.fr/equipe.html) (A1). Recommandation : réinitialiser les comptes, vérifier la suppression de `p.m***@`, imposer MFA, surveiller les connexions. Ne pas tester.

**C5 (moyenne). Hygiène externe : DMARC/SPF et informations techniques exposées.** Vu : DMARC `p=none`, SPF avec `include:spf.protection.outlook.com` alors que le MX est Zimbra, pas de DKIM observé ; l'[offre du 2026-09-12](https://www.pme-fictive.lizurey.fr/recrutement.html) cite Windows Server 2016/2019, AD, Sage, Zimbra, FortiGate 60F, Veeam et le RDP ; [LinkedIn](https://www.google.com/search?q=%22PME+Fictive+SAS%22+linkedin) confirme Fortinet/Zimbra/Windows et 43 salariés ; les [métadonnées PDF](https://www.pme-fictive.lizurey.fr/plaquette.pdf) donnent `k.b***` et `D:\Partage\...` ; le [RDAP](https://rdap.org/domain/pme-fictive.lizurey.fr) expose le responsable informatique (`TL123-FICTIF`) en tech-c. Risque : phishing au nom du domaine, fraude au virement, ciblage des produits et versions. Source : [DNS Google (SPF)](https://dns.google/query?name=pme-fictive.lizurey.fr&type=TXT), [DMARC](https://dns.google/query?name=_dmarc.pme-fictive.lizurey.fr&type=TXT) (A1), recrutement (A2), LinkedIn (B2), métadonnées (A1), RDAP (A1). Recommandation : publier DKIM, passer DMARC à `quarantine` puis `reject`, retirer l'include Outlook ; retirer versions et produits des offres, nettoyer les métadonnées, utiliser des adresses de fonction, revoir le tech-c.

## 4. Personnes et identifiants exposés

Convention `prenom.nom@pme-fictive.lizurey.fr`. Quatre adresses publiques : `m.d***@` (DG), `t.l***@` (responsable informatique), `k.b***@` (comptable et achats), `contact@` (standard). Deux sont dans la fuite : `m.d***@` et `t.l***@` (C4). `t.l***` est la personne la plus exposée (page équipe, theHarvester, offre, WHOIS, GitHub, LinkedIn, fuite). L'ancien responsable `p.m***@` (Wayback 2022) doit être vérifié. Recommandation : réinitialiser, MFA, adresses de fonction, revue des comptes sortants.

## 5. Ce que nous n'avons pas fait et pourquoi

Aucune action active hors bac à sable : pas de scan de ports, pas de `nuclei`, pas de tentative de connexion, aucun identifiant testé, aucun hash cassé, pas de LinkedIn connecté. Les `dig`/`dnsx` et la lecture de `robots.txt` sont limités au bac à sable. Analyse figée au 2026-11-02 ; Shodan daté du 2026-10-03 au 2026-10-14 ; versions et CVE non confirmées (B2/B3) ; l'archive de 48 Mo n'a pas été analysée. La carte a été exportée de Maltego (étape A6). Incohérence non tranchée : 120 salariés sur le site, 43 sur LinkedIn. La fuite est d'origine inconnue (F3) et n'a pas été testée. Limites légales : charte OSINT, articles 323-1 et suivants du Code pénal.

## 6. Journal de bord (annexe)

| Horodatage | Action | Outil | Source (URL) | Résultat | Cotation |
|------------------|---------------|------------------|------------------------------------------------------------|------------------------------------------------------------------|----------|
| 2026-11-27 10:00 | périmètre | crt.sh | https://crt.sh/?q=%25.pme-fictive.lizurey.fr | 6 noms ; dev-old exp. 2025-07-19 ; vpn exp. 2025-02-17 | A2 |
| 2026-11-27 10:05 | résolution | subfinder/dnsx | subfinder -d pme-fictive.lizurey.fr -silent puis dnsx -silent -a -resp | 5 A ; vpn NXDOMAIN ; autodiscover CNAME mail | A1 |
| 2026-11-27 10:09 | DNS | dig / DNS Google | https://dns.google/query?name=pme-fictive.lizurey.fr&type=MX ; https://dns.google/query?name=pme-fictive.lizurey.fr&type=TXT | MX 10 mail ; SPF include Outlook ; DMARC p=none ; pas de DKIM observé | A1 |
| 2026-11-27 10:14 | WHOIS/RDAP | RDAP | https://rdap.org/domain/pme-fictive.lizurey.fr ; https://rdap.org/ip/203.0.113.10 | créé 2014-03-18 ; expire 2027-03-18 ; NS ns1/ns2.registrar-fictif ; tech-c TL123-FICTIF ; AS64496 Hebergeur Fictif SAS, Bordeaux (même ASN pour .11/.7) | A1 |
| 2026-11-27 10:18 | exposition | Shodan | https://www.shodan.io/host/203.0.113.10 | Shodan 2026-10-14 ; www + extranet sur la même IP ; 80/443 nginx 1.24.0 ; 3389 RDP EXTRANET-SRV WS2016 | B2 |
| 2026-11-27 10:22 | exposition | Shodan | https://www.shodan.io/host/203.0.113.11 | Shodan 2026-10-11 ; 25/443/587/993 Postfix/Dovecot/Zimbra | B2 |
| 2026-11-27 10:26 | exposition | Shodan | https://www.shodan.io/host/198.51.100.7 | Shodan 2026-10-03 ; 80 Apache 2.4.49, Index of / ; 22 OpenSSH 7.6p1 ; CVE-2021-41773 7.5 et CVE-2021-42013 9.8 suggérées, non vérifiées | B2/B3 |
| 2026-11-27 10:28 | vulnérabilités | NVD | https://nvd.nist.gov/vuln/detail/CVE-2021-41773 ; https://nvd.nist.gov/vuln/detail/CVE-2021-42013 | CVE documentées, non testées | B2 (doc) / B3 (applicabilité) |
| 2026-11-27 10:33 | archive/robots | Wayback | https://web.archive.org/web/20250430/http://dev-old.pme-fictive.lizurey.fr/ ; https://dev-old.pme-fictive.lizurey.fr/robots.txt | capture 2025-04-30 ; backup 48 Mo, phpMyAdmin 4.9, old-site ; robots /backup/, /admin/, /old-site/ | B2/A1 |
| 2026-11-27 10:38 | site | navigateur | https://www.pme-fictive.lizurey.fr/ | WordPress 6.4.2 ; 120 salariés revendiqués | A1 |
| 2026-11-27 10:41 | équipe | navigateur/Wayback | https://www.pme-fictive.lizurey.fr/equipe.html ; https://web.archive.org/web/20220510/https://www.pme-fictive.lizurey.fr/equipe.html | 4 adresses (3 nominatives + contact) ; 2022 `p.m***@`, remplacé par `t.l***` en 2024 | A1/B2 |
| 2026-11-27 10:43 | recrutement | navigateur | https://www.pme-fictive.lizurey.fr/recrutement.html | offre 2026-09-12 ; adresse `t.l***@` en clair ; Windows 2016/2019, AD, Sage, Zimbra, FortiGate 60F, Veeam, RDP | A2 |
| 2026-11-27 10:47 | personnes | theHarvester | theHarvester -d pme-fictive.lizurey.fr -b crtsh,certspotter,duckduckgo,hackertarget | 4 e-mails, 5 hôtes | A2 |
| 2026-11-27 10:51 | fuite | Have I Been Pwned | https://haveibeenpwned.com/ | 2 adresses du domaine, SHA1 non salé | F3/A1 |
| 2026-11-27 10:56 | code | GitHub | https://github.com/pme-fictive/outils-extranet/blob/main/export_erp.py ; https://github.com/pme-fictive/outils-extranet/blob/main/config.example.ini | auteur T. Lefebvre ; clé API, DB Export2023!, 10.20.0.15, rdp_host | A1 |
| 2026-11-27 11:00 | commits | GitHub | https://github.com/pme-fictive/outils-extranet/commits/main | clé en dur depuis 2025-02-07, toujours au 2026-06-03 | A1 |
| 2026-11-27 11:05 | documents/LinkedIn | Google dorks | https://www.google.com/search?q=site%3Apme-fictive.lizurey.fr+filetype%3Apdf ; https://www.google.com/search?q=%22PME+Fictive+SAS%22+linkedin | 2 PDF (plaquette, certificat EN 9100) ; 43 salariés déclarés, profil Thomas L. Fortinet/Zimbra/Windows | B2 |
| 2026-11-27 11:10 | métadonnées | exiftool | https://www.pme-fictive.lizurey.fr/plaquette.pdf | auteur `k.b***` ; chemin `D:\Partage\...` | A1 |
| 2026-11-27 11:25 | synthèse | analyse | toutes sources | 5 constats, risque critique | — |
| 2026-11-27 11:55 | carte | Maltego | https://www.maltego.com/ | Export Graph to Image | — |

## 7. Carte de la surface d'attaque (annexe)

![Carte de la surface d'attaque](osint.png)


Légende : le domaine est au centre ; `www` et `extranet` partagent `203.0.113.10`, donc le RDP exposé sur `extranet` met aussi le site vitrine dans le même périmètre. `dev-old` est isolé sur `198.51.100.7`, mais chez le même hébergeur (AS64496) : un incident chez l'hébergeur ou un défaut de segmentation touche les trois. Les liens pointillés relient la personne la plus exposée (`t.l***`) à la fuite ; le dépôt GitHub expose l'hôte RDP de l'extranet, lien que le tableau ne montre pas.


---
Marquage TLP:AMBER : la fiche contient des détails exploitables sur une organisation nommée ; diffusion limitée au membre et au CERT.

Boher-Sanchez Solan, Lamblot Camille, Loisance Lucas
