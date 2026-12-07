# Step 5: listen to your network

Zeek records every TLS and SSH handshake it sees on a mirrored port. Handshakes are not encrypted,
so this shows the key exchange that real traffic uses, in both directions, without decrypting anything.

1. Ask your network team for a mirror (SPAN) port at the internet edge and between main segments.
2. Run `sudo ./zeek-run.sh <interface> <log-dir>` on a machine connected to it, or use your existing Zeek.
3. Let it run for at least a week.
4. Set `ZEEK_LOG_DIR` in `config.env` to the folder with `ssl.log`, `ssh.log` and `x509.log`.
   `run-all.sh` copies the logs into your results. JSON and the default TSV format both work.

Notes:
- TLS 1.3 encrypts certificates, so `x509.log` only shows certificates from TLS 1.2 connections.
- Use a recent Zeek. Older versions print new post-quantum groups as numbers (the inventory still decodes the common ones).
- Zeek logs only hold handshake details. If you ever save raw packet captures, delete them when you are done.
