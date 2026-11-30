# Checklist de validation / preuves de soutenance

| # | Exigence | Commande / action | Preuve à conserver |
|---|---|---|---|
| 1 | Backend, DB, auth, rôles, données privées | Connexion de deux utilisateurs et un admin | 3 écrans + DB créée |
| 2 | Failles avant correction | `pytest tests/test_lab_comparison.py -v` | 4 démonstrations LAB-01..04 (conditions volontairement vulnérables) |
| 3 | Correctifs | `pytest tests/test_security.py -v` | Tests IDOR 403, SQLi sans exfiltration, XSS échappé, cookie HttpOnly |
| 4 | Image multi-stage et non-root | `docker image inspect helpdesk-security:local`; `docker compose exec web id` | 10001:10001, deux `FROM`, historique exclu |
| 5 | Security Gate | Jenkins `ci/security_gate.sh` | rapports/output cinq outils et blocage réel à provoquer en branche de démo |
| 6 | Secrets | `git status --short`, Gitleaks `git` | absence de secrets, historique contrôlé ; démonstration rotation fictive |
| 7 | Kubernetes | `kubectl get pods -n helpdesk` | Pod Ready, SecurityContext, PVC |
| 8 | Politiques réseau | voir commandes ci-dessous | communication interne OK / externe bloquée |
| 9 | Admission | `bash ci/verify_admission.sh` | `unsafe-pod.yaml` rejeté (Kyverno ou PSA) |
| 10 | DAST | `ci/dast_kind.sh` avec identifiants éphémères | ZAP JSON et preuve d'authentification / alertes réellement constatées |
| 11 | Monitoring | IDOR 403, `/metrics`, `kubectl logs` | événement JSON `forbidden_ticket`, request ID et compteur |
| 12 | Réponse à incident | suivre `REPONSE_INCIDENT.md` | chronologie et mesures prises |
| 13 | Livrables | Git, README, rapport 6-10 p, slides et Annexes | URL dépôt et fichiers PDF |

## Test de segmentation réseau (Calico actif)

```bash
kubectl apply -f examples/allowed-client.yaml -f examples/blocked-client.yaml
kubectl -n helpdesk wait pod/allowed-client --for=condition=Ready --timeout=120s
kubectl -n default wait pod/blocked-client --for=condition=Ready --timeout=120s

# Depuis le même namespace : DOIT fonctionner
kubectl -n helpdesk exec allowed-client -- curl -fsS --max-time 5 http://helpdesk/health

# Depuis un autre namespace : DOIT être bloqué (timeout attendu)
kubectl -n default exec blocked-client -- curl --max-time 5 http://helpdesk.helpdesk.svc.cluster.local/health

kubectl -n helpdesk delete pod allowed-client
kubectl -n default delete pod blocked-client
```

**Attention** : la simple présence des manifests `NetworkPolicy` ne prouve pas que le CNI les applique. Ne pas déclarer la segmentation validée tant que les deux tests ci-dessus ne sont pas exécutés.

## DAST authentifié : condition de conformité à vérifier

Le fichier `zap/automation.yaml` effectue une authentification par navigateur Firefox headless. Il faut vérifier dans les journaux ZAP qu'il a réellement réussi à se connecter et qu'il a scanné des pages accessibles seulement au rôle utilisateur. Le DAST ne couvre pas automatiquement toutes les vulnérabilités métier. Pour le rapport, seuls les résultats visibles dans ZAP sont comptés comme confirmés par ZAP. Les 4 tests de comparaison Flask/pytest constituent des preuves de laboratoire distinctes.

## Preuves non fournies à l'avance

Ce dépôt est livré en code et documentation ; il ne contient aucune fausse capture d'exécution, de scanner, de Jenkins ou de cluster. Ces preuves doivent être produites sur votre ordinateur.
