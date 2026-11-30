# Plan de réponse à incident — consultation illicite de ticket

Scénario : un utilisateur authentifié tente d'accéder à `/tickets/<id>` appartenant à un autre compte de **notre application de test**.

1. **Détecter** — générer un événement `forbidden_ticket` avec horodatage ISO, `request_id`, `actor_id` et `route` (sans mot de passe ni contenu des tickets). Consulter `/metrics` et `docker compose logs web` ou `kubectl logs deployment/helpdesk -n helpdesk`.
2. **Qualifier** — corréler le code HTTP 403, la session, l'heure et les actions connexes. Attention : un seul 403 n'établit pas la malveillance ; vérifier le contexte.
3. **Contenir** — suspendre temporairement le compte de test, empêcher les tentatives répétées (WAF/rate limiting à prévoir en production) et limiter l'accès réseau si nécessaire.
4. **Éradiquer** — vérifier l'absence de régression sur le contrôle d'accès objet (`ticket.owner_id` vs `g.user.id`). Corriger tout appel non protégé.
5. **Rétablir** — exécuter `pytest`, reconstruire l'image, refaire les scans, restaurer l'accès normal.
6. **Apprendre** — ajouter un test de non-régression, documenter le bilan (chronologie, impact, actions, limites).

## Démonstration minimale

Créer Alice et Bob avec des mots de passe fictifs. Bob crée son ticket. Alice tente la consultation du ticket de Bob sur sa **propre application**, par exemple par changement manuel de l'identifiant dans l'URL. Le système répond 403, `helpdesk_security_events_total{event="forbidden_ticket"}` augmente et un JSON `security_event` est écrit. Capturer cette séquence dans le rapport.

## Limites

- Le moteur de détection minimal est basé sur les logs/compteurs in-process. Il ne remplace pas un SIEM ou une corrélation multi-nœuds.
- `suspicious_search` n'est qu'un indicateur heuristique, pouvant générer des faux positifs.
- Un rebond à l'horizontale ou une attaque sans requête détectable nécessite des contrôles complémentaires.
