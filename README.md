# Lumi Sentinelle Lite

A free WordPress plugin: a daily, **read-only** security check with email alerts.

- Known vulnerabilities in installed plugins, themes and WordPress (Wordfence Intelligence, with **your own free API key**); vulnerabilities already exploited (CISA KEV catalog) come first.
- WordPress core files and WordPress.org plugin files compared with the official checksums.
- New administrator accounts.
- Risky settings (file editor, errors shown to visitors, "admin" login, PHP without security fixes).

It never changes, blocks or deletes anything. No online request before an administrator gives consent. Nothing is sent to the author.

The plugin itself is in [`lumi-sentinelle-lite/`](lumi-sentinelle-lite/) (see its `readme.txt`, including the "External services" section). French translation included.

## Tests

`tests/` runs the plugin in a real WordPress (Docker, internet cut and simulated): `bash tests/lancer-essai-lite.sh lumi-sentinelle-lite` (needs the tools from the author's test kit; comments in French).

## License

GPL-2.0-or-later. See [LICENSE](LICENSE).

Vulnerability data: Wordfence Intelligence (Defiant, Inc.), shown with its copyright notice, license and a link to each record. Exploited vulnerabilities: CISA KEV catalog (CC0 1.0); not endorsed by CISA.
