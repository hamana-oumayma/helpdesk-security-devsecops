# HelpDesk Security — Projet DevSecOps (ING-5-SSIR)

**Application de tickets informatiques, version sécurisée + laboratoire de failles locales**, accompagnée de Docker, Jenkins, Semgrep, Trivy, Gitleaks, Kubernetes/kind + Calico, Kyverno, OWASP ZAP et monitoring minimal. Conçu pour respecter le cahier des charges fourni, sous réserve de l'exécution et des preuves finales sur la machine de l'équipe.

> ⚠️ Ce dépôt est une base de projet complète en code, mais **pas une validation de soutenance automatique**. Les outils externes, le cluster et les scans doivent être installés, exécutés et documentés. **Aucun résultat de scan n'est inventé.** Les tests offensifs sont limités à votre application sur un environnement local/dédié.

## Structure

```text
helpdesk-security/
├── app/                  # Flask sécurisé (routes, templates, journaux JSON)
├── labs/baseline.py      # 4+ failles VOLONTAIRES, LOCAL SEULEMENT
├── tests/                # Pytest sécurisé + comparaison baseline
├── Dockerfile            # Multi-stage, user 10001, base slim
├── compose.yaml          # localhost:8080 + volume de données
├── Jenkinsfile           # Tests, build, Security Gate, K8s, DAST
├── ci/                   # scripts CI / déploiement / admission / ZAP
├── k8s/                  # namespace, PVC, Deployment, Service, policies
├── zap/automation.yaml   # plan ZAP avec authentification par navigateur
├── scripts/              # génération secret, démarrage local, rotation
├── examples/             # Pods de test autorisé / bloqué / refusé
└── docs/                 # menace STRIDE, rapport, annexes et incident
```

## Pré-requis

- Windows PowerShell et VS Code ; Docker Desktop + Docker Compose ; Git ; Python 3.12+ pour démarrer.
- Pour l'intégration : Jenkins, un **agent Linux** avec Docker CLI/socket, Python 3, `kubectl`, `kind` ; accès Internet lors des installations.
- Pour Kubernetes : kind avec Calico (ou autre CNI qui fait respecter NetworkPolicy), Kyverno (installé via Helm), au moins quelques Go de RAM disponibles.
- Ne jamais exposer le laboratoire vulnérable à une autre machine.

## 1. Démarrer sous Windows — méthode recommandée Docker

Dans **PowerShell**, se placer dans ce dossier et exécuter :

```powershell
python scripts/init_env.py
docker compose up -d --build
docker compose ps
```

Ouvrir **http://127.0.0.1:8080**. Cliquer sur « Créer un compte » pour créer un utilisateur normal. Pour l'administrateur (mot de passe demandé de façon interactive et non visible) :

```powershell
docker compose exec web flask --app wsgi:app create-user admin@lab.invalid --role admin
```

Pour le deuxième utilisateur, utiliser l'inscription `/register` avec une adresse fictive différente. Créer un ticket par utilisateur. Les clients ne peuvent voir que leurs tickets ; l'admin peut traiter tous les tickets.

**Option sans Docker :** créer le venv et installer les dépendances, puis démarrer le serveur local.

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.\.venv\Scripts\python.exe scripts/start_local.py
```

Le serveur de développement ne doit jamais être utilisé comme serveur public.

## 2. Tests de sécurité avant / après

```powershell
.\.venv\Scripts\python.exe -m pytest -q -v
```

Pour créer ensuite le dépôt sur lequel Gitleaks analysera l’historique : `git init`, `git add .`, `git commit -m "initial HelpDesk"` (vérifier préalablement que `.env` et `instance/` ne sont pas suivis).

Les tests de `tests/test_lab_comparison.py` confirment que les erreurs **existent** dans une version de labo isolée. Ceux de `tests/test_security.py` confirment qu'elles sont corrigées dans l'application livrée.

Pour visualiser la version vulnérable **uniquement sur le même PC** :

```powershell
$env:LAB_ONLY = "1"
$env:LAB_PASSWORD = "DemoPasswordOnly123!"
.\.venv\Scripts\python.exe labs/baseline.py
```

Ouvrir **http://127.0.0.1:8089**. Comptes fictifs `alice@lab.invalid` et `bob@lab.invalid`, même mot de passe fictif défini localement. Le laboratoire volontairement vulnérable **ne doit pas être exposé**, conteneurisé ou déployé en production. Ne le scannez qu'avec des outils autorisés sur votre PC.

## 3. Construire et contrôler le conteneur

```powershell
docker build -t helpdesk-security:local .
docker compose exec web id
```

Le résultat attendu pour `id` est UID/GID 10001. La présence d'une image construite ne prouve pas encore qu'elle est sans CVE. Il faut exécuter les scans.

## 4. CI/CD Jenkins

Voir `Jenkinsfile` et `docs/POLITIQUE_SECURITE.md`.

- Agent Linux Docker : label Jenkins **`linux-docker`**, accès moteur Docker local, Python 3.
- Les 5 contrôles indépendants bloquent en cas de résultat non conforme : Semgrep code, Trivy dépendances, Trivy image, Gitleaks historique et Trivy IaC.
- Aucun secret dans le pipeline ; `helpdesk-zap-user` est un identifiant Jenkins de type **Username with password** pour l'utilisateur de test.
- Par défaut, `RUN_K8S=false` permet de tester jusqu'au Security Gate. **Pour l'évaluation finale, activer `RUN_K8S=true`** et effectuer toutes les étapes de déploiement, ZAP et admission. Sans ce paramètre, le socle complet n'est PAS validé.
- Les CLI / bases de vulnérabilités nécessitent une connexion Internet à jour. Tester les outils un par un sur l'agent avant l'évaluation ; ne pas désactiver le gate pour le faire passer.

## 5. Kubernetes kind avec segmentation réelle

> Utiliser **Git Bash** pour les scripts `.sh`, ou exécuter les commandes individuellement dans PowerShell.

**Ne jamais effacer ou réutiliser** d'autres clusters/VM du PC. Création d'un nouveau cluster nommé `helpdesk` :

```powershell
kind create cluster --name helpdesk --config k8s/kind-config.yaml
kubectl apply -f https://raw.githubusercontent.com/projectcalico/calico/v3.33.0/manifests/calico.yaml
kubectl wait --for=condition=Ready nodes --all --timeout=300s
```

⚠️ **Vérifier les conflits d’adresses** : le CIDR de Pods `192.168.0.0/16` du guide Calico peut chevaucher des réseaux VMware existants (`192.168.50.0/24`, etc.). Si tel est le cas, adapter ensemble le CIDR du cluster et celui du pool Calico selon la documentation avant création ; ne pas lancer ce cluster avec un chevauchement.

La configuration Calico suit le guide officiel. Vérifier les versions et manifets avant installation : https://docs.tigera.io/calico/latest/getting-started/kubernetes/kind

Installer Kyverno selon la documentation officielle, par exemple :

```powershell
helm repo add kyverno https://kyverno.github.io/kyverno/
helm repo update
helm install kyverno kyverno/kyverno -n kyverno --create-namespace
kubectl -n kyverno rollout status deployment/kyverno-admission-controller --timeout=300s
```

Préparer les objets Kubernetes et le secret généré **en dehors du dépôt Git** :

```powershell
kubectl apply -f k8s/namespace.yaml
python scripts/k8s_secret.py
kubectl apply -f k8s/kyverno-policy.yaml
docker build -t helpdesk-security:local .
kind load docker-image helpdesk-security:local --name helpdesk
kubectl apply -f k8s/pvc.yaml -f k8s/app.yaml -f k8s/networkpolicy.yaml
kubectl -n helpdesk rollout status deployment/helpdesk --timeout=180s
kubectl -n helpdesk port-forward service/helpdesk 8081:80
```

Ouvrir **http://127.0.0.1:8081**. Dans un autre terminal, créer l'admin du cluster :

```powershell
kubectl -n helpdesk exec -it deployment/helpdesk -- flask --app wsgi:app create-user admin@lab.invalid --role admin
```

**Attention :** SQLite utilise un PVC, une seule réplique et le mode `Recreate`. Ce choix est adapté au mini-projet, pas à un environnement multi-répliques.

### Preuves Kubernetes

```powershell
kubectl get pods,pvc,svc,networkpolicy -n helpdesk
kubectl apply --dry-run=server -f examples/unsafe-pod.yaml
```

La deuxième commande **doit échouer** : le Pod non durci est rejeté. Suivre `docs/VALIDATION.md` pour prouver un flux autorisé dans `helpdesk` et un autre bloqué depuis `default`. Sans CNI compatible, une NetworkPolicy YAML ne garantit pas un refus réel.

### HTTPS et cookies

`COOKIE_SECURE=false` est utilisé uniquement pour le labo HTTP sur `127.0.0.1`. En production réelle, activer HTTPS derrière un reverse proxy de confiance et positionner `COOKIE_SECURE=true`. Ne pas exposer ce cluster au public tel quel.

## 6. ZAP authentifié après déploiement

Le fichier `zap/automation.yaml` utilise l'authentification navigateur (Firefox headless) pour scanner **notre propre instance** avec un utilisateur fictif. Il lance spider + scan actif et écrit `reports/helpdesk-zap.json`. Les identifiants ZAP sont fournis par variables d'environnement ou Jenkins Credentials, pas par fichier commité.

Depuis l'agent **Linux Jenkins**, le script `ci/dast_kind.sh` lance automatiquement un port-forward vers le Service Kubernetes, puis ZAP. La phase ZAP est **après** le déploiement dans `Jenkinsfile`.

Pour Windows, utiliser ZAP Desktop avec `http://127.0.0.1:8081` et une authentification configurée via *Authentication Tester*. Comparer le rapport de la version de laboratoire et celui du correctif. Le nombre d'alertes confirmées doit être reporté **uniquement après le scan réel**.

## 7. Surveillance, alerte et réponse

La consultation d'un ticket d'un autre utilisateur retourne `403`, émet un JSON `security_event` avec `request_id`, sans données sensibles, et incrémente le compteur `/metrics`.

```powershell
docker compose logs --tail 100 web
```

Après avoir reproduit l'incident de test, voir `docs/REPONSE_INCIDENT.md` et `docs/VALIDATION.md`. L'agrégation est locale au processus et ne remplace pas un SIEM centralisé.

## 8. Livrables de fin de projet

- Dépôt Git avec code et pipeline fonctionnel, historique propre.
- Rapport **PDF 6–10 pages** à renseigner depuis `docs/RAPPORT_SECURITE_MODELE.md` en y insérant les preuves mesurées.
- Slides et démo live : gate échoue + gate passe, image et déploiement durcis, admission refuse, ZAP authentifié, incident détecté.
- Une fiche `docs/ANNEXE_B_CONTRIBUTION.md` remplie **par personne**, et `docs/ANNEXE_A_THEME.md` pour la réservation.
- Déclaration de toute utilisation de l'IA et de ce qui a été vérifié humainement.

## Sources officielles

- Cahier des charges du professeur (PDF fourni séparément du dépôt Git).
- [Flask](https://flask.palletsprojects.com/en/stable/)
- [Dockerfile best practices](https://docs.docker.com/build/building/best-practices/)
- [Jenkins Pipeline](https://www.jenkins.io/doc/book/pipeline/)
- [Semgrep](https://semgrep.dev/docs/)
- [Trivy](https://trivy.dev/docs/latest/)
- [Gitleaks](https://github.com/gitleaks/gitleaks)
- [Kubernetes NetworkPolicy](https://kubernetes.io/docs/concepts/services-networking/network-policies/)
- [Calico sur kind](https://docs.tigera.io/calico/latest/getting-started/kubernetes/kind)
- [Kyverno Pod Security](https://kyverno.io/docs/guides/pod-security/)
- [OWASP ZAP Automation](https://www.zaproxy.org/docs/automate/automation-framework/)

## Sécurité et honnêteté

Ce projet est un **environnement d'enseignement**. Les attaques ont lieu uniquement sur l'instance que vous possédez et contrôlez. Aucun secret réel. Les scripts de CI, ZAP et Kubernetes sont fournis mais nécessitent installation et validation des outils sur votre machine ; ne pas présenter leurs résultats comme obtenus sans les avoir exécutés.

## Preuves complémentaires du cahier des charges

- `docs/GUIDE_PARTIES_MANQUANTES.md` : DAST comparatif ZAP (baseline vs Kubernetes), rejeu d'attaque et plan de réponse, RBAC, image non-root, blocage du pipeline par un secret ou une CVE critique, « révoquer puis purger ».
- `docs/AJOUTS_RAPPORT.md` : textes à intégrer au rapport final.
