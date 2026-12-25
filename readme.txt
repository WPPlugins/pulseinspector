=== PulseInspector ===
Contributors: dadx10091
Tags: security, htaccess, performance, diagnostics, integrity
Requires at least: 6.2
Tested up to: 7.2
Requires PHP: 7.4
Stable tag: 1.0.0
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Lightweight modular security, atomic .htaccess Safe Rollback, load diagnostics, and integrity monitoring built for shared-hosting WordPress sites.

== Description ==

**PulseInspector** is a completely free, self-contained, modular WordPress security and shared-hosting diagnostics plugin — with **zero hidden limits, zero paywalls, zero external trackers, zero telemetry, and zero external CDNs**.

Designed specifically for shared hosting, PulseInspector stops abusive traffic before PHP boots, translates server bottlenecks into plain language, and monitors critical site integrity without bloating your database. Every module is strictly lazy-loaded on demand: if a module is disabled, its files are never loaded and it registers zero WordPress hooks.

= 1. Entrance Shield (Pre-PHP Edge Protection) =

* **One-Click Protection Levels:** Choose from *Soft (Compatible)*, *Optimal for Shared Hosting (Recommended)*, or *Strict* presets.
* **AI Crawler & SEO Scraper Blocking:** Stops aggressive bots (`GPTBot`, `ClaudeBot`, `CCBot`, `Bytespider`, `Amazonbot`, `SemrushBot`, `AhrefsBot`, `MJ12bot`, `DotBot`, and more) at the `.htaccess` layer (Apache 2.4+ / OpenLiteSpeed) including `/wp-json/`, while keeping `Googlebot`, `Bingbot`, regular REST traffic, and payment/CRM webhooks (`Stripe`, `Monobank`, etc.) untouched.
* **XML-RPC & Search Flood Protection:** Full pre-PHP `/xmlrpc.php` blocking or soft pingback/multicall disabling, plus protection against abusive `?s=` search and filter floods without breaking WooCommerce cart, checkout, or `/wp-json/`.
* **Uploads & Sensitive File Hardening:** Blocks PHP execution in `wp-content/uploads/` and protects `wp-config.php` and hidden dotfiles (`.env`, `.git`), while honestly reporting if a front-end Nginx proxy bypasses `.htaccess` for static assets.
* **PHP-Layer Hardening & Login Limiter:** Disables the built-in theme/plugin file editor, hides the WordPress version generator, blocks user enumeration (`?author=N` and `/wp/v2/users` for unauthorized users), and throttles `wp-login.php` brute-force attacks using transients on verified `REMOTE_ADDR` without auto-whitelisting shared reverse-proxy IPs.

= 2. Load Radar & Health Pulse (Diagnostics & Trends) =

* **Traffic-Light Health Pulse:** Translates server metrics and security alerts into clear green/yellow/red verdicts with concrete action buttons.
* **Local SVG Trend Charts:** Built-in 24-hour and 7-day SVG charts (no Chart.js or external CDNs) tracking total hits, bot hits, blocked load, average PHP execution time, and peak RAM.
* **Zero-Bloat Collection:** Uses atomic hourly MySQL upserts (or external Redis/Memcached object cache when present) into a 14-day rotated metrics table — never writing per-hit rows into `wp_options`.
* **4-Bucket Shared-Hosting Diagnostics:** Tracks search/bot/AJAX traffic, passive 1-in-N PHP/RAM/SQL sampling + on-demand plugin & theme benchmark, `wp_options` autoload weight (Top-10 heaviest options), overdue WP-Cron jobs, WooCommerce Action Scheduler queues, OPcache usage, persistent object cache, page cache headers, InnoDB vs MyISAM engines, and active static asset delivery (HTTP/2, Brotli/Gzip, Cache-Control, Nginx static bypass).

= 3. Integrity Guardian (File & Admin Watchdog) =

* **Official WordPress Core Checksums:** Verifies WordPress core files against the official WordPress.org Core Checksums API using the true core distribution locale (`$wp_local_package`), with caching and graceful handling for unlisted builds.
* **Critical File SHA-256 Baselines:** Tracks `.htaccess`, `wp-config.php`, and root `index.php` in `{prefix}pulseinspector_file_hashes` with one-click baseline acceptance and automatic `.htaccess` baseline synchronization after legitimate Safe Rollback updates.
* **Uploads PHP Malware Scanner:** Safely scans `wp-content/uploads/` for `.php`, `.phtml`, `.phar`, `.php5`, `.php7`, and `.php8` files without following symlinks and within strict shared-hosting time/entry budgets.
* **Administrator Roster & PHP Hygiene:** Alerts on unapproved administrator accounts, checks `auto_prepend_file` / `auto_append_file`, and flags overly permissive file permissions on `wp-config.php` and `.htaccess`.

= Atomic Safe Rollback Engine =

Every `.htaccess` write is wrapped in a site-isolated transactional mutex and `# BEGIN PulseInspector ... # END PulseInspector` markers:
1. Captures a full backup with SHA-256 verification.
2. Writes atomically using `flock()`.
3. Runs a 5-second authenticated loopback self-test; any non-200 response triggers an instant automatic rollback to the exact original SHA-256.
4. Starts a 10-minute administrator confirmation window (plus a one-time emergency rollback token) that automatically reverts unconfirmed changes.

= Privacy & External Services =

PulseInspector v1.0.0 is fully self-contained and respects user privacy by design:
* **Zero Telemetry & Zero Trackers:** PulseInspector does not collect, store, or transmit analytics, usage tracking, or personal data to any external server (`telemetry_opt_in` is permanently `false` and no telemetry UI or outbound sender is active in v1.0.0).
* **Zero External CDNs:** All CSS, JavaScript, SVG charts, and tooltips are bundled locally inside the plugin.
* **Single Optional External Service (WordPress.org Core Checksums API):** When you manually run or schedule an *Integrity Guardian* scan, PulseInspector sends a read-only GET request to the official WordPress.org Core Checksums API (`https://api.wordpress.org/core/checksums/1.0/`). In the request query parameters, only the installed WordPress version (`version`) and core distribution package locale (`locale`, e.g. `en_US`) are sent; no visitor personal data, user accounts, or site content are transmitted. As with any standard outbound HTTP request, standard network-level HTTP metadata (including your site server's public IP address and User-Agent) is naturally visible to `api.wordpress.org` servers. See the [WordPress.org Privacy Policy](https://wordpress.org/about/privacy/).
* **Translation Ready:** Fully internationalized under the `pulseinspector` text domain for WordPress.org language packs (`translate.wordpress.org`), with an in-plugin interface language switcher.

== Installation ==

1. Upload the `pulseinspector` folder to `/wp-content/plugins/` or install the ZIP via **Plugins -> Add New -> Upload Plugin**.
2. Activate **PulseInspector** through the WordPress **Plugins** screen.
3. Open **PulseInspector** in the WordPress admin menu to inspect the **Health Dashboard**, enable an **Entrance Shield** preset, or run an **Integrity Watchdog** scan.

== Frequently Asked Questions ==

= Can PulseInspector break my site when editing .htaccess? =

PulseInspector protects every `.htaccess` edit with its **Safe Rollback** engine. Before writing, it creates a SHA-256 backup and performs an immediate 5-second HTTP 200 loopback self-test. If your server returns HTTP 500 or any error, PulseInspector automatically restores the exact original `.htaccess`. After passing, you still have a 10-minute confirmation window and a one-time emergency rollback link.

= Does PulseInspector work on Nginx, Apache, and OpenLiteSpeed? =

Yes. PulseInspector auto-detects Apache, OpenLiteSpeed, Nginx reverse proxy + Apache/OpenLiteSpeed, and Pure Nginx (with manual override available). Pre-PHP `.htaccess` rules are applied on Apache and OpenLiteSpeed stacks, while PHP-layer hardening, Login Limiter, Load Radar, Diagnostics, and Integrity Guardian work across all stacks.

= Will Entrance Shield block Google, Bing, WooCommerce checkout, or payment webhooks? =

No. Search engines (`Googlebot`, `Bingbot`, `Applebot`, `DuckDuckBot`), WooCommerce cart/checkout/account routes, regular `/wp-json/` REST requests, and payment/CRM webhooks (`Stripe`, `Monobank`, etc.) are explicitly preserved. You can also add custom User-Agent exceptions at any time.

= Does PulseInspector send any data or telemetry to external servers? =

No. PulseInspector v1.0.0 is 100% free, autonomous, and sends **zero telemetry or tracking data**. The only optional external call is a read-only request to the official `https://api.wordpress.org/core/checksums/1.0/` endpoint during *Integrity Guardian* core verification. Only the WordPress version and core package locale are sent in the request parameters and no visitor personal data is transmitted (standard HTTP network metadata such as the site server's public IP address is naturally visible to `api.wordpress.org`).

= Does uninstalling PulseInspector leave anything behind? =

No. Deleting the plugin via WordPress runs `uninstall.php`, which cleanly removes the `# BEGIN PulseInspector` block from `.htaccess`, removes the protected `wp-content/uploads/pulseinspector/` lock directory, drops all three `pulseinspector_*` custom database tables, deletes all plugin options and transients, and unschedules all cron jobs.

== Changelog ==

= 1.0.0 =
* **Initial MVP v1.0.0 Release.**
* **Core Foundation:** Lightweight PSR-4 autoloader, strict lazy module registry, versioned MySQL 8.4/dbDelta schema (`pulseinspector_metrics_hourly`, `pulseinspector_events`, `pulseinspector_file_hashes`), bounded event log (1,000 rows / 7-day rotation) with dynamic multilingual message rendering, and clean `uninstall.php`.
* **Safe Rollback Engine:** Site-isolated transactional locking (`flock()` + MySQL `GET_LOCK` fallback), SHA-256 verified backups, one-time cryptographic loopback probe token, 10-minute confirmation window, emergency rollback token, and controlled crash-test tool.
* **Environment & Speed Audit:** Web server stack detection + manual override, LSAPI/PHP-FPM handler display, real client IP proxy check, active static assets probe (Nginx bypass, Brotli/Gzip, Cache-Control, TLS ALPN HTTP/2), OPcache usage & OOM audit, Redis/Memcached detection, Page Cache check, InnoDB vs MyISAM audit, and WP-Cron mode diagnostics.
* **Entrance Shield Module:** 3 one-click protection presets (*Soft*, *Optimal*, *Strict*), pre-PHP AI/SEO crawler blocking (including `/wp-json/`), XML-RPC protection, `?s=` search & filter flood protection, uploads PHP execution block, sensitive file hardening, PHP hardening (file editor, WP version, user enumeration blocking for guests and subscribers), and transient-based login rate limiter.
* **Load Radar & Health Pulse:** Traffic-light dashboard with actionable verdicts, local inline SVG 24h/7d charts, atomic SQL hourly metrics aggregation (zero `wp_options` writes without external object cache), passive 1-in-N PHP/RAM/SQL sampling, on-demand plugin & theme benchmark, `wp_options` autoload Top-10 audit, overdue WP-Cron & Action Scheduler inspection, and secured `pulseinspector/v1` REST API.
* **Integrity Guardian Module:** Official WordPress.org Core Checksums verification (using `$wp_local_package`), SHA-256 baseline monitoring for `.htaccess`, `wp-config.php`, and `index.php` with Safe Rollback auto-sync, symlink-safe `wp-content/uploads/` PHP scanner, administrator roster monitoring, and `auto_prepend_file`/`auto_append_file` + POSIX permissions checks.
* **Localization & Privacy:** Translation-ready (`pulseinspector` text domain), zero external CDNs, and zero telemetry.

== Upgrade Notice ==

= 1.0.0 =
Initial public MVP v1.0.0 release of PulseInspector.
