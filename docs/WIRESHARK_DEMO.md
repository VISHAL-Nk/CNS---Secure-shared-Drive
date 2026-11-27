# Wireshark / tcpdump demo: clear text vs TLS (about 3 minutes)

1. Start the clear-text demo listener and the TLS gateway:
   `python run_secure.py --plain-demo`   (HTTP on :8080 is UNSAFE and only for this demo; HTTPS on :8443)
2. Start a capture on the loopback interface: Wireshark filter `tcp.port == 8080 || tcp.port == 8443`
   (or `sudo tcpdump -i lo -A -s0 'port 8080 or port 8443'`).
3. Log in as `student1` once through **http://localhost:8080** and once through **https://localhost:8443**.
4. Compare:
   * Port 8080: *Follow TCP stream* shows `POST /api/login` with `{"username":"student1","password":"Study@1234"}`,
     the CSRF token and the session cookie in clear text. A passive sniffer can take over the session.
   * Port 8443: Client Hello (SNI, supported groups), Server Hello (TLS 1.3), then only `Application Data` records;
     the certificate chain is visible in TLS 1.2 captures (encrypted in 1.3). No credentials anywhere.
5. Force an old protocol: `openssl s_client -connect localhost:8443 -tls1_1` -> handshake failure (minimum is TLS 1.2).
6. Rogue CA: `curl https://localhost:8443/` without `--cacert instance/pki/ca.pem` -> certificate verification fails.

`python -m attacks.lab` automates 1-6 with a relay acting as the on-path attacker (results in `docs/ATTACK_LAB_RESULTS.md`).
