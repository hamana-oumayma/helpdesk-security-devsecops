# Rapport de sécurité — HelpDesk Security (MODÈLE À COMPLÉTER)

**Cours :** DevSecOps — ING-5-SSIR  
**Équipe :** À renseigner  
**Enseignant :** À renseigner  
**Date :** À renseigner

> Ce fichier est une structure de rapport. Aucune capture ni résultat de scan n'a été inventé. Mettre les preuves réelles avant dépôt. Objectif : export PDF d'environ 6–10 pages.

## 1. Contexte et objectifs (~1/2 page)

Présenter HelpDesk, le périmètre de test isolé et les exigences applicables. Rappeler qu'une application fonctionnelle ne prouve pas la sécurité et qu'un pipeline vert ne garantit pas l'absence de failles.

## 2. Architecture et surface d'attaque (~1 page)

Architecture : navigateur → Flask (tickets, comptes, rôles) → SQLite ; Docker multi-stage non-root ; Jenkins → Semgrep/Trivy/Gitleaks → kind + Calico + Kyverno → ZAP → journaux/alertes.

Captures attendues : pages de connexion/tickets, image Docker avec utilisateur effectif non-root, architecture schématique.

## 3. Modèle STRIDE et cartographie OWASP (~1 page)

Insérer le tableau du fichier `MODELE_MENACE.md`, l'expliquer, et référencer l'édition OWASP réellement utilisée.

## 4. Vulnérabilités AVANT correction (~2 pages)

| ID | Localisation | Cause | Démonstration (preuve) | Risque | Correctif | Re-test |
|---|---|---|---|---|---|---|
| LAB-01 | route IDOR | aucune vérification owner | capture de lecture du ticket Bob par Alice | divulgation | HTTP 403 | capture |
| LAB-02 | template `safe` | rendu de HTML non fiable | capture XSS en lab | script navigateur | autoescape+CSP | capture |
| LAB-03 | recherche SQL | interpolation dans requête | capture SQLi dans lab | fuite | placeholders | capture |
| LAB-04 | cookie session | pas de HttpOnly | capture entête Set-Cookie | exposition | HttpOnly+SameSite | capture |

Pour le scan DAST ZAP authentifié : noter **le nombre réel** et les **identifiants exacts** des alertes observées avant/après. Ne pas prétendre que ZAP détecte automatiquement une IDOR ou 2 vulnérabilités si le rapport n'en fait pas la preuve.

## 5. Security Gate et politique (~1 page)

Insérer sortie Jenkins d'un build bloqué volontairement et d'un build réussi, captures des cinq contrôles, exception/justification si nécessaire. Voir `POLITIQUE_SECURITE.md`.

## 6. Secrets, conteneur et Kubernetes (~1 page)

Démontrer absence de `.env` dans le dépôt/image, révocation avant purge (valeurs fictives), non-root, network deny, test de communication autorisée/refusée, rejet du Pod `unsafe`.

## 7. DAST authentifié et observabilité (~1 page)

Joindre le JSON ZAP et les paramètres d'authentification non sensibles ; confirmer que l'utilisateur est authentifié pendant le scan. Démontrer le compteur `forbidden_ticket`, un log corrélé et les actions du plan incident. Distinguer failles trouvées par ZAP et celles prouvées par pytest / tests manuels.

## 8. Limites et bilan (~1/2 page)

Discussion honnête : portée des règles, faux positifs, limite des scans sur logique métier, SQLite mono-réplique, cookies Secure=false pour HTTP local, absence éventuelle de TLS, limites de la surveillance en mémoire, niveau réel de segmentation selon CNI.

## Références

- OWASP Top 10 : https://owasp.org/www-project-top-ten/
- OWASP ZAP : https://www.zaproxy.org/docs/automate/automation-framework/
- Jenkins Pipeline : https://www.jenkins.io/doc/book/pipeline/
- Kubernetes NetworkPolicy : https://kubernetes.io/docs/concepts/services-networking/network-policies/
- Kyverno Pod Security : https://kyverno.io/docs/guides/pod-security/
- Trivy : https://trivy.dev/docs/latest/

## Déclaration d'utilisation de l'IA

Décrire honnêtement les outils IA effectivement utilisés pour préparer le code, le rapport, les tests ou la documentation, puis les vérifications humaines effectuées (obligation du cahier des charges).
