# Guide : produire les preuves manquantes du cahier des charges

Toutes les démos visent **uniquement notre application**, en local ou sur un runner GitHub éphémère.
Chaque étape dit quelle **capture** prendre pour le rapport.

| # | Exigence du cahier | Ce qui a été ajouté au dépôt | Ce que vous devez lancer |
|---|---|---|---|
| A | §4.6 : deux failles confirmées par ZAP, avant puis après | `ci/dast_compare.sh`, `zap/automation-compare.yaml`, `scripts/compare_zap.py`, `scripts/dast_login.py` | Workflow « Kubernetes et admission » |
| B | §4.7 : attaque rejouée → journaux → plan de réponse | `scripts/replay_attack.py`, `scripts/check_alert.py --report` | même workflow |
| C | §4.5 : moindre privilège (RBAC) | `k8s/serviceaccount.yaml` + `serviceAccountName` | même workflow |
| D | §4.1 : l'image tourne sans root et n'embarque ni secret ni `.git` | étape « Image - Vérifier non-root… » + Trivy `vuln,secret` | Workflow « Security Gate » (automatique) |
| E | §4.3 : un **secret poussé** casse le pipeline | — | Branche `demo/fuite-secret` (étape E) |
| F | §4.3 : une **vulnérabilité critique** casse le pipeline | — | Branche `demo/cve-critique` (étape F) |
| G | §4.4 : « révoquer d'abord, purger ensuite » | `scripts/rotate_key.py` (existait déjà) | Suite de l'étape E |

---

## 0. Pousser les ajouts

```bash
git checkout -b ajouts-cahier-des-charges     # ou appliquer le patch fourni
git add -A && git commit -m "Ajout DAST comparatif, RBAC, rejeu d'attaque, controles image"
git push -u origin ajouts-cahier-des-charges
```
Ouvrez une Pull Request vers `main`. Le Security Gate doit passer au vert, puis fusionnez-la.

## A + B + C. Workflow Kubernetes (une seule exécution)

GitHub → **Actions** → « HelpDesk - Kubernetes et admission » → **Run workflow**.
La durée passe à environ 25 à 30 minutes, à cause des deux scans ZAP.

Captures à prendre :
1. **RBAC** : étape « Vérifier le moindre privilège RBAC ». La sortie doit afficher `no` pour `get secrets`, `list pods`, etc.
2. **Attaque rejouée** : étape « Rejouer une attaque… ». La sortie doit montrer `[IDOR] … HTTP 403`, les lignes `ALERTE: forbidden_ticket request_id: …` et `PLAN DE RÉPONSE DÉCLENCHÉ`.
3. **DAST comparatif** : la page *Summary* du run affiche le tableau « Avant / Après » (le fichier `reports/dast-comparatif.md`).
4. Téléchargez l'artefact **helpdesk-preuves-securite** : il contient `zap-avant.json`, `zap-apres.json`, `dast-comparatif.md`, `incident.md` et `metrics-apres-attaque.txt`.

Ce qu'on attend de ZAP sur la baseline (port 8089) :
- XSS réfléchie sur `/search?q=` (règle 40012), presque certaine car la baseline utilise `|safe` ;
- injection SQL sur `q` (règle 40018 ou 40024 SQLite), très probable ;
- cookie sans HttpOnly (règle 10010), relevé par le scan passif sur la réponse de `POST /login`.

L'étape échoue volontairement si **moins de deux** failles sont confirmées avant puis absentes après.

**Si l'étape échoue :**
- Si le tableau montre « Non détectée par ZAP » partout, l'authentification n'a pas fonctionné : vérifiez dans `zap-avant.json` que `/search` apparaît bien.
- Ne trichez pas sur le seuil. Écrivez dans le rapport ce que ZAP a réellement trouvé : le cahier valorise l'honnêteté.

## D. Image non-root (automatique)

À chaque push, le workflow **Security Gate** affiche `USER de l'image : 10001:10001`, `uid effectif: 10001` et `OK: ni .git, ni labs, ni .env…`. Trivy image scanne aussi les **secrets** embarqués.
→ Prenez une capture de ces deux étapes.

## E + G. Secret poussé → pipeline bloqué → révoquer → purger

On simule la fuite de **notre propre** `SECRET_KEY` de développement local : c'est une clé de test, sans valeur réelle.

### E1. Lancer l'appli locale et garder un cookie de session
```bash
python scripts/init_env.py          # si .env n'existe pas encore
python scripts/start_local.py       # http://127.0.0.1:8080, dans un 1er terminal
```
Créez un compte, connectez-vous, puis copiez la valeur du cookie `session` (F12 → Application → Cookies).
```bash
curl -s -o /dev/null -w "%{http_code}\n" -b "session=VALEUR_COPIEE" http://127.0.0.1:8080/tickets
# → 200 (la session est valide)
```

### E2. Pousser la « fuite » sur une branche de démo (jamais sur main)
```bash
git checkout main && git pull
git checkout -b demo/fuite-secret
grep SECRET_KEY .env | sed 's/^/LEAKED_/' > config_demo.py    # copie la clé de test dans un fichier suivi
git add config_demo.py && git commit -m "DEMO: fuite volontaire d'un secret de test"
git push -u origin demo/fuite-secret
```
Ouvrez une PR `demo/fuite-secret → main`. **Gitleaks échoue** avec une sortie caviardée (`REDACTED`).
→ Capture du job rouge et de la ligne Gitleaks : c'est la preuve du §4.3 pour les secrets.

> Si Gitleaks ne détecte rien (la règle générique dépend de l'entropie), mettez une valeur plus longue : `python -c "import secrets;print('API_SECRET_TOKEN = \"'+secrets.token_urlsafe(48)+'\"')" > config_demo.py`. Il faut alors aussi régénérer `.env` à l'étape suivante.

### G1. RÉVOQUER d'abord
```bash
python scripts/rotate_key.py        # nouvelle SECRET_KEY dans .env
# arrêter puis relancer python scripts/start_local.py
curl -s -o /dev/null -w "%{http_code}\n" -b "session=VALEUR_COPIEE" http://127.0.0.1:8080/tickets
# → 302 (redirection vers /login) : l'ancienne clé et ses sessions sont mortes
```
Sur Kubernetes, l'équivalent est `python scripts/k8s_secret.py && kubectl -n helpdesk rollout restart deployment/helpdesk`.
→ Capture **200 avant / 302 après** : c'est la preuve que la rotation est faite AVANT le nettoyage.

### G2. PURGER ensuite
```bash
pip install git-filter-repo
cd .. && git clone https://github.com/hamana-oumayma/helpdesk-security-devsecops.git purge-tmp && cd purge-tmp
git checkout demo/fuite-secret
git filter-repo --path config_demo.py --invert-paths --force
git log --oneline --all -- config_demo.py      # → vide (main n'a jamais contenu ce fichier, il ne change pas)
git remote add origin https://github.com/hamana-oumayma/helpdesk-security-devsecops.git
git push --force origin demo/fuite-secret
```
Le commit de fuite devient vide et disparaît, donc la PR n'a plus de différence avec `main`. Relancez le contrôle à la main : **Actions → « HelpDesk - Security Gate » → Run workflow → branche `demo/fuite-secret`**. **Gitleaks repasse au vert**. Vous pouvez ensuite fermer la PR et supprimer la branche.
→ Capture du `git log` vide et du job vert.

**À écrire dans la réflexion critique :** GitHub peut garder l'ancien commit accessible (référence de la PR, caches, forks). C'est exactement pour ça que la révocation passe en premier : un secret qui a fuité doit être considéré comme compromis, quel que soit le nettoyage fait ensuite.

## F. Vulnérabilité critique → pipeline bloqué
```bash
git checkout main && git checkout -b demo/cve-critique
echo "Django==3.2.0  # DEMO: version volontairement vulnerable (CVE critiques connues)" >> requirements.txt
git commit -am "DEMO: dependance avec CVE critique" && git push -u origin demo/cve-critique
```
Ouvrez une PR. **Trivy SCA** (et Trivy image) échoue avec plusieurs CVE `CRITICAL` de Django 3.2.0.
→ Capture, puis fermez la PR **sans la fusionner** et supprimez la branche.

## Après les démos : compléter le rapport
Le texte prêt à coller se trouve dans `docs/AJOUTS_RAPPORT.md`.
