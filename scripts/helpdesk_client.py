"""Petit client HTTP (stdlib uniquement) pour NOTRE application HelpDesk de test.

Utilisé par :
  - scripts/dast_login.py      -> obtenir un cookie de session pour ZAP ;
  - scripts/replay_attack.py   -> rejouer une attaque pour la détection.

Ne jamais pointer ces scripts vers un système qui ne nous appartient pas.
"""
import http.cookiejar
import re
import urllib.error
import urllib.parse
import urllib.request

CSRF_RE = re.compile(r'name="csrf_token" value="([^"]+)"')


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):  # garder les 302 visibles
        return None


class HelpDeskClient:
    def __init__(self, base_url):
        self.base = base_url.rstrip("/")
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.jar), _NoRedirect()
        )

    def request(self, method, path, data=None):
        body = urllib.parse.urlencode(data).encode() if data is not None else None
        req = urllib.request.Request(self.base + path, data=body, method=method)
        try:
            with self.opener.open(req, timeout=15) as resp:
                return resp.status, resp.read().decode("utf-8", "replace"), dict(resp.headers)
        except urllib.error.HTTPError as err:  # 3xx/4xx/5xx sont des résultats attendus
            return err.code, err.read().decode("utf-8", "replace"), dict(err.headers)

    def csrf(self, path):
        status, page, _ = self.request("GET", path)
        match = CSRF_RE.search(page)
        if not match:
            raise RuntimeError(f"Jeton CSRF introuvable sur {path} (HTTP {status})")
        return match.group(1)

    def form(self, path, fields, with_csrf=True):
        data = dict(fields)
        if with_csrf:
            data["csrf_token"] = self.csrf(path)
        return self.request("POST", path, data)

    def register(self, email, password):
        return self.form("/register", {"email": email, "password": password})

    def login(self, email, password, with_csrf=True):
        status, _, _ = self.form("/login", {"email": email, "password": password}, with_csrf)
        if status != 302:
            raise RuntimeError(f"Connexion refusée pour {email} (HTTP {status})")
        return status

    def session_cookie(self, name="session"):
        for cookie in self.jar:
            if cookie.name == name:
                return cookie.value
        raise RuntimeError("Aucun cookie de session reçu")
