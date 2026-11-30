# Modèle de menace STRIDE — HelpDesk Security

## Actifs, frontières de confiance

Actifs : comptes, hachages de mots de passe, tickets privés, sessions, code Git, image Docker, secret d'application, journaux de sécurité. La frontière 1 sépare navigateur/HTTP du backend Flask. La frontière 2 sépare utilisateur et administrateur. La frontière 3 sépare conteneur et cluster Kubernetes.

| STRIDE | Scénario | Mesure | Preuve attendue |
|---|---|---|---|
| S — Spoofing | Usurpation de session | Identifiants hachés, cookies HttpOnly/SameSite, gestion de session | test `test_session_cookie_http_only` |
| T — Tampering | Injection SQL en recherche | Paramétrage SQL + restriction par propriétaire | `test_sqli_is_not_exploitable` |
| R — Repudiation | Un compte consulte une réservation/ticket étranger | Logs JSON avec request ID, action, identifiant d'acteur sans payload | `test_idor_block_and_metric` + journal |
| I — Information disclosure | IDOR : lire le ticket d'autrui | Vérification propriétaire ou admin avant affichage | HTTP 403 + métrique |
| D — Denial of Service | Surcharge applicative | Limite de taille de requête, quotas CPU/RAM, timeout côté reverse proxy à ajouter | preuve partielle ; limiter davantage en production |
| E — Elevation of privilege | Se déclarer admin à l'inscription | rôle affecté côté serveur, contrôle admin sur mise à jour | `test_registration_only_user` |

## Failles historiques du laboratoire

| Référence | Emplacement avant correction | Cause / impact | Correctif démontré |
|---|---|---|---|
| LAB-01 — IDOR | `labs/baseline.py` route `/tickets/<id>` | Aucune validation du propriétaire ; lecture de données tierces | `app/__init__.py:ticket_detail` contrôle owner/admin et 403 |
| LAB-02 — XSS | `labs/baseline.py` template `|safe` + `/search` | Insertion de HTML non fiable ; script dans le navigateur | Autoescape Jinja, CSP `script-src 'self'` |
| LAB-03 — SQLi | `labs/baseline.py:search` | Construction SQL via f-string ; possibilité de lire d'autres tickets | placeholders SQL `?` dans `app/__init__.py:search` |
| LAB-04 — cookie faible | `labs/baseline.py` configuration de session | Manque HttpOnly ; lecture du cookie par JS en cas de XSS | `SESSION_COOKIE_HTTPONLY=True`, `SameSite=Lax` ; Secure=true sous TLS |

Le laboratoire doit être exécuté uniquement sur `127.0.0.1:8089`, jamais sur une interface publique. Ces exemples ne démontrent pas l'absence de toute autre vulnérabilité.

Correspondances indicatives OWASP Top 10 : Injection (SQLi), Broken Access Control (IDOR), mauvaise configuration de sécurité (cookies), risque d'injection dans le navigateur (XSS). Vérifier le classement exact en fonction de l'édition OWASP du rapport.
