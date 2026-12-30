# Lab 11 — Edge Hardening: TLS, Headers, Rate Limits, and WAF

## Task 1
* **Redirect Status Code:** `HTTP/1.1 308 Permanent Redirect`. I chose `308` rather than `301` because `308` permanently redirects HTTP to HTTPS while strictly preserving the HTTP request method and body (so an accidental `POST /rest/user/login` over HTTP is not silently downgraded to a `GET` request).
* **TLS 1.3 Connection & Protocol Table:**
  * Negotiated TLS 1.3 handshake (`openssl s_client -tls1_3`): `Protocol version: TLSv1.3`, `Ciphersuite: TLS_AES_256_GCM_SHA384`.
  * `drwetter/testssl.sh:3.2 --protocols` output:
    * `SSLv2: not offered (OK)`
    * `SSLv3: not offered (OK)`
    * `TLS 1: not offered`
    * `TLS 1.1: not offered`
    * `TLS 1.2: offered (OK)`
    * `TLS 1.3: offered (OK): final`
* **Security Headers Returned (all with `always`):**
  * `Strict-Transport-Security: max-age=31536000; includeSubDomains; preload`
  * `X-Frame-Options: DENY`
  * `X-Content-Type-Options: nosniff`
  * `Referrer-Policy: strict-origin-when-cross-origin`
  * `Permissions-Policy: camera=(), geolocation=(), microphone=()`
  * `Content-Security-Policy-Report-Only: default-src 'self'; img-src 'self' data:; script-src 'self' 'unsafe-inline' 'unsafe-eval'; style-src 'self' 'unsafe-inline'`
* **CSP Report-Only vs. Enforcement:** Enforcing a strict CSP without `'unsafe-inline'` or `'unsafe-eval'` immediately breaks OWASP Juice Shop's Angular bundle (inline styles, dynamic template evaluation, and external badge/avatar assets fail to load). To reach enforcement safely, I would first attach a `report-uri` / `report-to` collector to `Content-Security-Policy-Report-Only`, collect violation reports across all user flows in staging and production, refactor inline scripts/styles or introduce nonces, and switch to `Content-Security-Policy` only after violation volume drops to zero.

## Task 2
* **Login Rate Limit & Sequence:** Configured `limit_req_zone $binary_remote_addr zone=login:10m rate=5r/m;` with `limit_req zone=login burst=5 nodelay;` and `limit_req_status 429;` on `location = /rest/user/login` (plus `limit_conn addr 20;` per client IP). Sending 14 rapid `POST` requests produced: `401 401 401 401 401 401 429 429 429 429 429 429 429 429` (the first 6 requests—1 initial + burst of 5—reached Juice Shop, and the next 8 were rejected at the edge with `429`).
* **TLS 1.3 Ciphersuite Restriction:** Configured `ssl_conf_command Ciphersuites TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256;`. Testing `openssl s_client -connect localhost:443 -tls1_3 -ciphersuites TLS_CHACHA20_POLY1305_SHA256` failed with a TLS handshake alert (`grep -icE 'alert|failure'` returned `1`).
* **Timeout Configuration & Proof:**
  * `client_header_timeout 10s` & `client_body_timeout 10s`: protects against Slowloris-style attacks where clients trickle headers or request bodies slowly to hold worker connections open.
  * `proxy_connect_timeout 5s`: prevents Nginx workers from hanging when the upstream `juice` container is unreachable or overloaded.
  * `proxy_read_timeout 15s` & `proxy_send_timeout 15s`: bounds how long Nginx waits for slow upstream responses or slow client downloads.
  * Firing proof: Opening a raw TCP socket to port 80 and sleeping 11 seconds without sending HTTP headers (`timeout 12 bash -c 'exec 3<>/dev/tcp/localhost/80; sleep 11; cat <&3'`) triggered Nginx's `10s` header timeout and closed the connection.
* **OCSP Stapling:** OCSP stapling lets Nginx fetch and cache the CA's signed revocation status and attach it directly to the TLS handshake, saving the client an extra external round-trip to the CA (and avoiding leaking which sites the client visits). I kept `ssl_stapling off` here because our certificate is self-signed and has no OCSP responder URL.
* **Zero-Downtime Certificate Rotation Runbook:**
  1. Generate or fetch the new certificate and private key into staging files (`localhost.crt.new` and `localhost.key.new`) and validate that their modulus/public keys match (`openssl x509 -noout -pubkey` vs. `openssl pkey -pubout`).
  2. Atomically move/rename the new files over `localhost.crt` and `localhost.key` (using `mv` on the same filesystem so readers never see a half-written file).
  3. Test the Nginx configuration before reloading (`docker exec lab11-nginx-1 nginx -t`).
  4. Send a graceful reload signal (`docker exec lab11-nginx-1 nginx -s reload`), which spawns new worker processes with the new certificate while existing workers finish serving active requests.
  5. Verify the live certificate serial and expiration date via `echo | openssl s_client -connect localhost:443 2>/dev/null | openssl x509 -noout -serial -dates`.
* **Bypassing Per-IP Rate Limits:** An attacker can bypass per-IP rate limiting by rotating source IPs across a botnet/proxy pool or by running credential stuffing across multiple accounts from distributed cloud functions. To defend against this, I would add application-level per-account lockout/backoff (`email` key) alongside CAPTCHA/MFA challenges after failed logins, and place an upstream CDN/WAF with ASN/behavioral reputation scoring in front of Nginx.

## Bonus
* **Plain Proxy vs. WAF Comparison:**
  * Plain hardened Nginx (`https://localhost/rest/products/search?q='%20OR%201=1--`): returned `HTTP 500` (Nginx forwarded the SQL injection payload directly to Juice Shop, triggering an unhandled SQLite syntax error).
  * OWASP CRS WAF (`http://localhost:8081/rest/products/search?q='%20OR%201=1--`): returned `HTTP 403` (blocked at the edge before reaching the backend).
* **CRS Rule Fired:** Rule `949110` (*Inbound Anomaly Score Exceeded*, triggered by SQLi detection rule `942100` via `libinjection`, which inspects query arguments for SQL tautologies and comment sequences like `' OR 1=1--`).
* **False Positive Evaluation:** Testing benign multi-word searches such as `?q=apple%20OR%20banana` returned `200 OK` without false blocks at Paranoia Level 1; however, legitimate product reviews or developer queries containing SQL syntax examples (such as `?q=1=1` or `SELECT * FROM`) trigger `403` blocks because CRS pattern-matches SQL keywords regardless of application context.
* **Production WAF Rollout Strategy:** Turning CRS blocking on immediately in production almost always blocks legitimate user traffic (rich-text forms, cookies, or search queries) and forces teams to disable the WAF entirely. Instead, I would deploy CRS in `DetectionOnly` mode for 1–2 weeks at Paranoia Level 1, analyze the top triggered rule IDs against real traffic logs, write narrow per-path/per-parameter rule exclusions (`SecRuleRemoveById` / `ctl:ruleRemoveTargetById`) for verified false positives, and only switch `SecRuleEngine On` after false positives are eliminated.
