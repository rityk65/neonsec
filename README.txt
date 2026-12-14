NEONSEC V2 — Cybersecurity Toolkit

Démarrage : ouvre index.html dans un navigateur moderne.
Pour SHA-256 et AES-256-GCM, utilise HTTPS ou localhost (Web Crypto API).
IP/DNS/RDAP/subdomain lookups nécessitent Internet et interrogent des services tiers.
Les sous-domaines proviennent de journaux publics de certificats (recon passive).
Le contrôle HTTP dépend de CORS et peut être incomplet.
La console est une simulation locale.
Le module de ports est une référence de services, pas un scanner TCP actif : les navigateurs ne permettent pas un scan TCP arbitraire. N'effectue des audits actifs que sur des systèmes dont tu as l'autorisation.
AES-256-GCM : la clé est une clé secrète de 32 octets (64 caractères hexadécimaux). La clé doit être conservée séparément et ne doit pas être partagée. Une perte de clé signifie une perte définitive des données.
