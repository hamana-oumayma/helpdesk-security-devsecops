# Textes à intégrer au rapport final

Les passages `[CAPTURE : …]` et `[À COMPLÉTER : …]` dépendent des exécutions du guide
`docs/GUIDE_PARTIES_MANQUANTES.md`. N'écrivez « Validée » que si la preuve existe vraiment.

---

## Page de garde : ajouter l'équipe

| Membre | Rôle principal |
|---|---|
| [Nom 1] | Intégration continue / Security Gate |
| [Nom 2] | Conteneur et Kubernetes |
| [Nom 3] | Secrets et tests dynamiques |
| [Nom 4] | Observabilité, réponse à incident, rapport |

---

## §2.3 bis : Emplacement, cause et impact de chaque faille AVANT correction

| ID | Faille (OWASP 2025) | Emplacement dans la baseline | Cause | Impact | Correctif (version sûre) |
|---|---|---|---|---|---|
| LAB-01 | IDOR (A01) | `labs/baseline.py` l. 62-71, route `GET /tickets/<id>` | Ticket lu par son seul identifiant, sans comparer `owner_id` à l'utilisateur connecté | Lecture des tickets de n'importe quel compte en changeant l'ID dans l'URL | `app/__init__.py` l. 216 : contrôle `owner_id` / rôle admin, sinon 403 et `forbidden_ticket` |
| LAB-02 | XSS stockée et réfléchie (A05) | stockée : l. 70-71 (`title|safe`, `description|safe`) ; réfléchie : l. 97-98, `GET /search` (`q|safe`) | Le filtre Jinja `|safe` désactive l'échappement HTML sur des données saisies par l'utilisateur | Exécution de JavaScript chez la victime (vol de session, actions en son nom) | Auto-échappement Jinja (templates sans `|safe`) + CSP `script-src 'self'` (l. 100) |
| LAB-03 | Injection SQL (A05) | l. 90-91, `GET /search` : f-string dans la requête | Saisie concaténée dans le SQL | `' OR 1=1 --` contourne le filtre propriétaire et expose les tickets de tous | Requêtes paramétrées `?` + échappement des jokers LIKE (l. 239-254) |
| LAB-04 | Cookie de session faible (A02) | l. 23-24 : `SESSION_COOKIE_HTTPONLY=False`, SameSite absent | Mauvaise configuration du framework | Cookie lisible par JavaScript : une XSS suffit pour voler la session | l. 29-31 : HttpOnly, SameSite=Lax, Secure activable (`COOKIE_SECURE`) |

*Les numéros de ligne correspondent au commit [À COMPLÉTER : hash court] du dépôt.*

---

## §5.1 : Politique de blocage justifiée (remplace le tableau actuel)

| Contrôle | Outil | Casse le build si… | Justification du seuil | Exceptions tolérées | Échéance |
|---|---|---|---|---|---|
| Tests | Pytest | un test échoue | Les tests de sécurité (IDOR, SQLi, XSS, cookie) sont des tests de non-régression : un échec signifie qu'une faille corrigée revient | aucune | immédiat |
| SAST | Semgrep `p/python` sur `app/` | une alerte ERROR | ERROR = règles à forte confiance (injection, désérialisation…). WARNING/INFO produisent trop de faux positifs pour bloquer et sont revus à la main. `labs/` est exclu car il est vulnérable par conception et n'est jamais livré | faux positif prouvé, avec commentaire `nosemgrep` justifié en revue | correction avant fusion |
| SCA | Trivy fs | une CVE CRITICAL | CRITICAL (CVSS ≥ 9) = exploitable à distance, souvent sans authentification. Bloquer aussi les HIGH sans correctif disponible paralyserait les livraisons sans gain réel | CVE sans correctif publié : ticket d'exception (`.trivyignore` + justification + date de revue) | CRITICAL 24 h ; HIGH 7 j (suivi, non bloquant) |
| Image | Trivy image (vuln + secret) | une CVE CRITICAL ou un secret dans l'image | Même logique que la SCA, appliquée au système de base Debian slim | idem SCA | idem |
| Secrets | Gitleaks, tout l'historique (`fetch-depth: 0`), sortie `--redact` | toute détection | Un secret qui fuit est exploitable quelle que soit sa « gravité » : aucun seuil n'a de sens | **aucune** ; un faux positif est traité par une allowlist commentée | rotation immédiate |
| IaC | Trivy config (Dockerfile + `k8s/`) | HIGH ou CRITICAL | Les mauvaises configurations HIGH (Pod privilégié, root, escalade) annulent directement le durcissement exigé au §4.5 | MEDIUM documentées | HIGH 7 j |
| DAST | ZAP après déploiement | alerte High | Une alerte High confirmée sur l'instance déployée signifie une faille exploitable en production. Les Medium (ex. « HTTP Only Site » en local sans TLS) sont acceptées et justifiées | Medium liées à l'absence de TLS en laboratoire | Medium 30 j |

**Limite assumée :** Trivy fs n'analyse que les dépendances à version figée (`==`). Avec `Flask>=3.1.2,<4`, c'est le scan de l'**image** qui voit la version réellement installée. Figer les versions (`pip-compile`) serait plus rigoureux.

---

## §5.2 bis : Le pipeline bloque un secret et une CVE critique

- **Secret poussé :** la PR `demo/fuite-secret` ajoute un fichier contenant la clé de test. Gitleaks échoue avec une sortie caviardée. [CAPTURE : job Gitleaks rouge]
- **Vulnérabilité critique :** la PR `demo/cve-critique` ajoute `Django==3.2.0`. Trivy SCA échoue sur [À COMPLÉTER : n] CVE CRITICAL. [CAPTURE : job Trivy rouge]
- Les deux branches sont fermées sans fusion.

---

## §5.3 : Gestion des secrets (remplace le paragraphe actuel)

- **Aucun secret dans le dépôt :** `.env` est généré localement par `scripts/init_env.py` et ignoré par Git. Gitleaks analyse tout l'historique (`fetch-depth: 0`) à chaque push.
- **Injection à l'exécution :** en local, la clé est lue dans `.env`. Dans Kubernetes, `scripts/k8s_secret.py` crée le Secret `helpdesk-runtime` via l'entrée standard (jamais en argument de commande ni dans Git), et le Pod le lit par `secretKeyRef`. L'image ne contient ni `.env` ni `.git` (vérifié en CI). Un Secret Kubernetes n'est qu'encodé en base64, pas chiffré : en production, il faudrait chiffrer etcd ou utiliser Vault / External Secrets.
- **Révoquer d'abord, purger ensuite (démontré) :**
  1. fuite volontaire de la `SECRET_KEY` de test sur une branche de démonstration, détectée par Gitleaks ;
  2. **révocation** : `scripts/rotate_key.py` puis redémarrage. Le même cookie de session passe de **HTTP 200** à **HTTP 302 → /login** : toutes les sessions signées avec l'ancienne clé sont invalidées [CAPTURE] ;
  3. **purge** : `git filter-repo --path config_demo.py --invert-paths` puis push forcé de la branche. `git log --all -- config_demo.py` ne renvoie plus rien et Gitleaks repasse au vert [CAPTURE].
- **Pourquoi cet ordre :** l'historique purgé peut survivre ailleurs (référence de la PR, caches GitHub, clones). La purge ne rend donc jamais un secret de nouveau sûr : seule la rotation le neutralise.

---

## §6.1 : Image Docker (ajouter)

Une étape CI vérifie à chaque build que `Config.User = 10001:10001`, que l'UID effectif n'est pas 0, et que `.git`, `labs/`, `.env` et `tests/` sont absents de l'image (`.dockerignore`). Trivy image scanne à la fois les CVE et les **secrets** embarqués : 0 trouvé. [CAPTURE : étape « Image - Vérifier non-root… »]

## §6.2 : Ligne à ajouter au tableau Kubernetes

| Moindre privilège RBAC | ServiceAccount dédié `helpdesk`, **sans aucun Role/RoleBinding**, jeton non monté. `kubectl auth can-i --list` confirme l'absence de droits : `get secrets`, `list pods` → no. [CAPTURE] |

---

## §7 : Tests dynamiques (remplace 7.2 et met à jour le bilan)

Le même plan ZAP (`zap/automation-compare.yaml`), authentifié par cookie de session, est lancé :
- **AVANT** sur la baseline vulnérable, en boucle locale sur le runner (jamais déployée dans le cluster) ;
- **APRÈS** sur l'application corrigée **déployée dans Kubernetes**.

[À COMPLÉTER avec `reports/dast-comparatif.md` :]

| Faille | Règle ZAP avant | Règle ZAP après | Verdict |
|---|---|---|---|
| LAB-02 XSS | ex. 40012 Cross Site Scripting (Reflected) | — | Confirmée puis corrigée |
| LAB-03 SQLi | ex. 40018 SQL Injection | — | Confirmée puis corrigée |
| LAB-04 Cookie | ex. 10010 Cookie No HttpOnly Flag | — | Confirmée puis corrigée |

**Limite :** ZAP ne détecte pas l'IDOR (LAB-01), qui est une faille de logique métier ; sa preuve reste manuelle et Pytest. Un scan sans alerte ne prouve pas l'absence de faille : il prouve seulement que les règles testées n'ont rien trouvé sur les pages explorées.

---

## §8 : Observabilité (ajouter)

- **Journaux sans donnée sensible :** les événements contiennent seulement l'horodatage, le type, `request_id`, `actor_id` et la route. Aucun mot de passe, contenu de ticket, cookie ou paramètre de requête n'est journalisé ; c'est vérifié par recherche dans les journaux après le rejeu.
- **Attaque rejouée automatiquement dans le pipeline** (`scripts/replay_attack.py`) contre l'instance Kubernetes : IDOR → 403, injection SQL → aucune fuite, 5 connexions échouées. Trois détections distinctes (`forbidden_ticket`, `suspicious_search`, `login_failed`), ce qui correspond au bonus « plusieurs détections ».
- **Déclenchement du plan :** `scripts/check_alert.py` applique des seuils (1 accès interdit, 1 recherche suspecte, 5 échecs de connexion) et génère la fiche d'incident `reports/incident.md` (Détecter → Qualifier → Contenir → Éradiquer → Rétablir → Apprendre). [CAPTURE : sortie « PLAN DE RÉPONSE DÉCLENCHÉ »]

---

## §9 bis : Réflexion critique : ce que nos contrôles ne prouvent PAS

- Un pipeline vert prouve seulement que **les règles configurées** n'ont rien trouvé, pas que l'application est sûre.
- SAST et DAST ne voient pas la logique métier : l'IDOR n'est couvert que par nos tests manuels et Pytest.
- La détection repose sur des compteurs en mémoire d'une seule réplique : un redémarrage les remet à zéro, et il n'y a ni SIEM ni alerte envoyée à un humain.
- `suspicious_search` est une heuristique par mots-clés, facile à contourner (encodage, variantes) et source de faux positifs.
- Le cluster kind est éphémère, sans TLS et sans chiffrement d'etcd ; les résultats ne valent pas pour une production.
- Les scores et nombres d'alertes sont des ordres de grandeur, propres à une exécution et à une version des outils.

---

## §9.3 : Déclaration d'usage de l'IA (version détaillée)

| Ce que l'IA a produit | Ce que l'équipe a vérifié / validé |
|---|---|
| Premières versions des scripts CI (`security_gate.sh`, workflows), des scripts `replay_attack.py`, `compare_zap.py`, `check_alert.py` | Exécution réelle en CI ; lecture ligne par ligne ; correction des erreurs (permissions ZAP, version Kyverno, commande Gitleaks) |
| Structure et reformulation du rapport | Chaque chiffre est relevé dans les journaux et captures ; aucun résultat non observé n'est affirmé |
| Propositions de seuils de blocage | Seuils discutés et justifiés par l'équipe (§5.1) |

---

## §9 : Tableau de conformité (lignes à mettre à jour après exécution)

| Exigence | État | Preuve |
|---|---|---|
| Security Gate avec cinq contrôles | Validée | blocage IaC (3 HIGH), **secret** (Gitleaks) et **CVE critique** (Trivy) |
| Révocation puis purge d'un secret | Validée | 200 → 302 après rotation, puis `filter-repo` et Gitleaks vert |
| Image non-root, sans secret ni historique | Validée | étape CI + Trivy `vuln,secret` |
| Kubernetes / réseau / admission / RBAC | Validée | + ServiceAccount sans droits |
| Deux failles confirmées par ZAP avant/après | [Validée si ≥ 2 dans `dast-comparatif.md`] | tableau §7 |
| Détection et réponse à incident | Validée | rejeu automatisé, 3 détections, fiche d'incident |
