# Security

CyberHomeGuard sees sensitive data about your home network, so security reports are taken seriously.

Please report vulnerabilities **privately** via GitHub: *Security > Report a vulnerability* in this repository.
Do not open a public issue. You will get an answer as soon as possible; this is a hobby project, so please allow a few days.

Good to know for your setup:

- The web interface speaks plain HTTP and is meant for the local network only. Use a VPN for access from outside,
  or a reverse proxy with TLS (`X-Forwarded-Proto: https` makes the session cookie `Secure`).
- Credentials in `/etc/cyberhomeguard/config.toml` should only be readable by root and the service (`chmod 640`).
- Use a separate FRITZ!Box user for CyberHomeGuard without internet access.
