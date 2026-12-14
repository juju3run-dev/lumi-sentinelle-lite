=== Lumi Sentinelle Lite ===
Contributors: justinlorthiois
Tags: security, vulnerability, file integrity, monitoring, alerts
Requires at least: 6.6
Tested up to: 7.2
Requires PHP: 8.1
Stable tag: 0.1.6
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

A daily, read-only security check with email alerts. It never changes, blocks or deletes anything on your site.

== Description ==

Every day at 06:30 (site time), Lumi Sentinelle Lite looks at your site. Urgent and important findings are emailed to the site administrator; the rest is listed on the plugin page:

* **Known vulnerabilities** in your installed plugins, themes and WordPress itself (Wordfence Intelligence, with your own free API key).
* **Modified WordPress files**: core files and WordPress.org plugin files are compared with the official checksums. Unknown PHP files in core folders or in WordPress.org plugins are reported.
* **New administrator accounts**, until you confirm you know them.
* **Risky settings** (read-only, shown on the plugin page only): file editor enabled, errors shown to visitors, an account called "admin", PHP version without security fixes.

Vulnerabilities in inactive plugins or themes, and missing core files, are also shown on the plugin page only.

What it does not do:

* It does not block, repair, update, delete or deactivate anything. It is a check, not a firewall.
* It sends nothing to the plugin author. There is no tracking, no account to create with us and no paid unlock: every feature in this plugin works for free, without time limit.
* It makes no online request until an administrator ticks the consent box in Tools > Lumi Sentinelle Lite.

Need human follow-up or help after an alert? The author offers paid services (monitoring by a person, intervention). They are optional and separate from this plugin.

== Installation ==

1. Install and activate the plugin.
2. Go to Tools > Lumi Sentinelle Lite.
3. Tick "Online checks" if you agree to the requests listed below.
4. Optional, free: create a Wordfence account, then Account > Integrations > create an API key, and paste it in the settings.
5. Click "Run the check now" to see the first results.

== Frequently Asked Questions ==

= Does it slow down my site? =

No for visitors: nothing runs on public pages. The check runs once a day in the background (WP-Cron). Downloading the vulnerability list can take up to a minute on a slow host; plugin files are compared for about 10 seconds per run, and the remaining plugins are compared on the next runs.

= Why do I need my own Wordfence key? =

The Wordfence Intelligence terms say an API key must not be shared. Each site owner creates their own key; it is free. Without a key, every other check still works.

= Some plugins are "not on WordPress.org (cannot be compared)". =

Premium or custom plugins have no official checksums, so their files cannot be compared.

= What is not checked? =

Must-use plugins, drop-ins, premium or custom plugins (no official checksums), and the contents of wp-content (uploads, cache). A custom plugin whose folder has the same name as a WordPress.org plugin will be compared with the WordPress.org plugin, which can give false alerts. Plugins that write PHP files in their own folder (some caches) can trigger "unknown PHP file" alerts.

= Is my Wordfence key safe? =

It is stored encrypted with your site security keys (wp-config.php). If those keys are not defined in wp-config.php, WordPress keeps them in the database, and the encryption then protects less. If the keys change, the plugin asks you to paste the Wordfence key again.

= What happens if I uninstall it? =

All its settings, results and its schedule are deleted.

== External services ==

This plugin connects to the services below only after an administrator ticks "Online checks" in Tools > Lumi Sentinelle Lite. It never sends data to the plugin author.

**WordPress.org checksums** (api.wordpress.org and downloads.wordpress.org)
Used to compare your WordPress core and WordPress.org plugin files with the official versions. Sent at each check (daily, and when you click "Run the check now"): your WordPress version and language, and the folder name and version of each installed plugin. The core checksums request uses WordPress's own user agent, which contains your site address; the plugin checksums requests use the user agent "Lumi-Sentinelle-Lite". Your server IP address is seen by the service, as for any request.
Privacy policy: https://wordpress.org/about/privacy/

**Wordfence Intelligence** (www.wordfence.com), provided by Defiant, Inc.
Used to download the public list of known WordPress vulnerabilities. Only used if you paste your own API key. Sent at each daily check, and at a manual check if the list is more than one hour old: your API key (in the Authorization header), your server IP address and the user agent "Lumi-Sentinelle-Lite" (no site address). Your list of plugins and themes is NOT sent: the list is downloaded and compared on your server.
Terms: https://www.wordfence.com/wordfence-intelligence-terms-and-conditions/ and https://www.wordfence.com/terms-of-service/ - Privacy policy: https://www.wordfence.com/privacy-policy/

Vulnerability data: Wordfence Intelligence. Each vulnerability is shown with a link to its record and with the copyright notice and license provided in the record (Defiant, and MITRE for CVE data).

== Privacy ==

The plugin stores, in your own database: its settings (the Wordfence key encrypted with your site salts), the last results, the list of known administrator logins, and a short log (60 lines). Alerts are emailed to the site administration address, or to the address you choose. Nothing is sent to the plugin author.

== Changelog ==

= 0.1.6 =
* The host time limit is restored right after the vulnerability list download, whatever the result (it no longer affects other work in the same request, such as other WP-Cron tasks).

= 0.1.5 =
* The longer time limit is now set only while the vulnerability list is downloaded.
* Translations now come from translate.wordpress.org (no bundled language files).

= 0.1.4 =
* The CISA KEV catalog is no longer used: the Wordfence list used by the plugin rarely carries CVE numbers, so the match could almost never work. It may come back once it works reliably.
* The CVE counter is replaced by the number of vulnerability records read.

= 0.1.3 =
* When Wordfence cannot be reached, the plugin page shows the exact reason (HTTP code, network error, Retry-After).
* A manual check reuses a vulnerability list downloaded less than one hour ago, to stay within Wordfence download limits.

= 0.1.2 =
* The Wordfence key field tells browsers and password managers not to fill in the site login password.

= 0.1.1 =
* The plugin page shows how many vulnerability records carry a CVE number (used to spot exploited vulnerabilities).

= 0.1.0 =
* First version: daily read-only check, email alerts, consent before any online request.
