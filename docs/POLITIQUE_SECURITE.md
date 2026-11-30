# Politique Security Gate — HelpDesk

## Objectif

Faire échouer une compilation qui contient un problème de sécurité non accepté, **avant tout déploiement**. Les cinq contrôles du cahier des charges sont exécutés dans `ci/security_gate.sh`, sans `|| true`.

| Contrôle | Outil | Règle de blocage proposée | Justification |
|---|---|---|---|
| Code source (SAST) | Semgrep | Règles `p/python` de sévérité ERROR sur `app/` | Vulnérabilités à corriger avant livraison ; tout résultat discuté en revue |
| Dépendances (SCA) | Trivy fs | CVE CRITICAL | Risque d'exécution de code / compromission majeur ; vérifier la pertinence et la disponibilité d'un correctif |
| Image Docker | Trivy image | CVE CRITICAL | L'image livrée ne doit pas embarquer une vulnérabilité critique connue non traitée |
| Secrets et historique Git | Gitleaks git | Toute fuite détectée (rapport caviardé) | Une fuite de secret est exploitable quel que soit le score CVSS |
| Fichiers de déploiement IaC | Trivy config | HIGH ou CRITICAL | Mauvaises configurations de privilège et exposition des workloads |
| DAST après déploiement | ZAP | HIGH (Medium documenté) | Scan sur instance de test et comptes fictifs, alertes vérifiées manuellement |

## Revue, faux positifs et exceptions

- Aucun contournement silencieux. Conserver le constat original et la preuve du faux positif.
- Exception temporaire uniquement avec un ticket décrivant : vulnérabilité, composant, impact réel, mesures compensatoires, décisionnaire, date de revue et échéance. Aucun secret n'est exempté.
- Proposition de SLA pédagogique (à valider avec l'enseignant) : CRITICAL 24 h, HIGH 7 jours, MEDIUM 30 jours, LOW 90 jours. Ces délais ne signifient pas qu'une exception est automatiquement acceptable.
- Les vulnérabilités **initiales** sont dans `labs/baseline.py`, non déployé. SAST de livraison analyse seulement `app/` ; les tests `tests/test_lab_comparison.py` prouvent leur présence et leur correction dans la version sûre. **Ne jamais mélanger le laboratoire et l'image de livraison**.
- `Dockerfile` exclut `labs`, historique Git, `.env` et `.git` via `.dockerignore`.
- Bloquer des CVE sans confirmer leur exploitabilité peut produire des faux positifs ; le rapport final doit discuter ces limites.

## Secrets

- Le fichier `.env` est généré localement et ignoré par Git.
- Pas de secret dans le dépôt, les logs, les captures ou l'image.
- Dans Kubernetes, injecter le secret au runtime via une ressource Secret créée séparément ; ce n'est **pas un coffre chiffré**. Pour une production réelle : chiffrement etcd, RBAC, rotation automatisée, Vault/External Secrets.
- Suite à une fuite : **révoquer/rotater en premier**, invalider les sessions, vérifier les accès, puis purger l'historique Git (par exemple `git filter-repo` sur copie de dépôt), forcer une resynchronisation coordonnée et relancer Gitleaks.
- Démonstration uniquement avec un secret de test éphémère sur un dépôt Git de simulation ; aucun token réel.

Sources : [OWASP Top 10](https://owasp.org/www-project-top-ten/), [Trivy](https://trivy.dev/docs/latest/), [Gitleaks](https://github.com/gitleaks/gitleaks).
