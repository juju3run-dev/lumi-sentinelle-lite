<?php
/**
 * Plugin Name:       Lumi Sentinelle Lite
 * Description:       Daily read-only security check: known vulnerabilities in your plugins and themes, modified WordPress files, new administrators and risky settings. Sends an email alert. Changes nothing on your site.
 * Version:           0.1.3
 * Requires at least: 6.6
 * Requires PHP:      8.1
 * Author:            Justin Lorthiois
 * License:           GPL-2.0-or-later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       lumi-sentinelle-lite
 * Domain Path:       /languages
 *
 * READ-ONLY: this plugin never deletes, disables, updates or blocks anything. It only writes its own options
 * (lumi_sentinelle_lite_*) and one temporary file (the vulnerability list), deleted right after reading.
 * Nothing is sent to the plugin author. No online request is made before an administrator ticks the consent box.
 *
 * @package Lumi_Sentinelle_Lite
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

if ( ! class_exists( 'Lumi_Sentinelle_Lite' ) ) {

	/**
	 * The whole plugin: settings, daily check, alerts, admin page.
	 */
	final class Lumi_Sentinelle_Lite {

		const VERSION     = '0.1.3';
		const OPT         = 'lumi_sentinelle_lite_settings';
		const STATE       = 'lumi_sentinelle_lite_state';
		const LOCK        = 'lumi_sentinelle_lite_lock';
		const LOG         = 'lumi_sentinelle_lite_log';
		const HOOK        = 'lumi_sentinelle_lite_daily';
		const SLUG        = 'lumi-sentinelle-lite';
		const URL_WF      = 'https://www.wordfence.com/api/intelligence/v3/vulnerabilities/scanner';
		const URL_KEV     = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
		const URL_KEV_LIC = 'https://www.cisa.gov/sites/default/files/licenses/kev/license.txt';
		const URL_CHK_EXT = 'https://downloads.wordpress.org/plugin-checksums/';
		const URL_HELP    = 'https://justinlorthiois.fr/';
		const BUDGET_S    = 25;
		const MAX_FEED    = 209715200; // 200 MB.
		const MAX_KEV     = 20971520;  // 20 MB.
		const MAX_LOG     = 60;
		const WF_REUSE_S  = 3600; // A manual check reuses a Wordfence list downloaded less than 1 hour ago (Wordfence limits downloads).
		const CHECK_TIME  = '06:30';
		const UA          = 'Lumi-Sentinelle-Lite/0.1.3';
		/** End of PHP security support (php.net/supported-versions.php, read 27/11/2026). */
		const PHP_EOL_DATES = array(
			'7.4' => '2022-11-28',
			'8.0' => '2023-11-26',
			'8.1' => '2025-12-31',
			'8.2' => '2026-12-31',
			'8.3' => '2027-12-31',
			'8.4' => '2028-12-31',
			'8.5' => '2029-12-31',
		);

		/* =====================================================================
		 * 1. Start, activation, schedule
		 * ===================================================================== */

		/** Hooks. */
		public static function start() {
			add_action( self::HOOK, array( __CLASS__, 'daily_check' ) );
			add_action( 'init', array( __CLASS__, 'load_translations' ) );
			add_action( 'init', array( __CLASS__, 'ensure_schedule' ) );
			add_action( 'admin_menu', array( __CLASS__, 'menu' ) );
			add_action( 'admin_post_lumi_sentinelle_lite_save', array( __CLASS__, 'save_settings' ) );
			add_action( 'admin_post_lumi_sentinelle_lite_run', array( __CLASS__, 'run_now' ) );
			add_action( 'admin_post_lumi_sentinelle_lite_admins_ok', array( __CLASS__, 'accept_admins' ) );
			add_filter( 'plugin_action_links_' . plugin_basename( __FILE__ ), array( __CLASS__, 'action_links' ) );
		}

		/** Bundled French translation (translate.wordpress.org files, when they exist, take priority). */
		public static function load_translations() {
			load_plugin_textdomain( 'lumi-sentinelle-lite', false, dirname( plugin_basename( __FILE__ ) ) . '/languages' ); // phpcs:ignore PluginCheck.CodeAnalysis.DiscouragedFunctions.load_plugin_textdomainFound -- bundled fr_FR file for sites installed from the zip.
		}

		/** Activation: schedule the daily check (no online request here). */
		public static function activate() {
			self::schedule();
		}

		/** Deactivation: remove the schedule. Settings are kept until uninstall. */
		public static function deactivate() {
			wp_clear_scheduled_hook( self::HOOK );
		}

		/** Re-creates the schedule if it disappeared (e.g. site migration). */
		public static function ensure_schedule() {
			$next = wp_next_scheduled( self::HOOK );
			// Re-align on 06:30 after a daylight-saving change or a time zone change ('daily' = fixed 24 h).
			if ( ! $next || abs( $next - self::next_time( self::CHECK_TIME, $next - 60 ) ) > 1800 ) {
				self::schedule();
			}
		}

		/** Daily at 06:30, site time. */
		public static function schedule() {
			wp_clear_scheduled_hook( self::HOOK );
			wp_schedule_event( self::next_time( self::CHECK_TIME, time() ), 'daily', self::HOOK );
		}

		/**
		 * Next timestamp for a HH:MM in the site time zone.
		 *
		 * @param string $hhmm Time, e.g. 06:30.
		 * @param int    $now  Current timestamp.
		 * @return int
		 */
		public static function next_time( $hhmm, $now ) {
			$tz = wp_timezone();
			$d  = new DateTimeImmutable( '@' . (int) $now );
			$d  = $d->setTimezone( $tz );
			list( $h, $m ) = array_map( 'intval', explode( ':', $hhmm ) );
			$t = $d->setTime( $h, $m, 0 );
			if ( $t->getTimestamp() <= $now ) {
				$t = $t->modify( '+1 day' );
			}
			return $t->getTimestamp();
		}

		/* =====================================================================
		 * 2. Settings (key stored encrypted)
		 * ===================================================================== */

		/** Default settings. */
		public static function defaults() {
			return array(
				'consent' => false,
				'wf_key'  => '',
				'email'   => '',
			);
		}

		/** Settings, merged with defaults. */
		public static function settings() {
			$s = get_option( self::OPT, array() );
			$s = is_array( $s ) ? array_merge( self::defaults(), $s ) : self::defaults();
			$s['consent'] = ! empty( $s['consent'] );
			return $s;
		}

		/** Where alerts go: chosen address, or the site admin email. */
		public static function recipient() {
			$s = self::settings();
			$e = is_email( $s['email'] ) ? $s['email'] : get_option( 'admin_email' );
			return (string) $e;
		}

		/** Encryption key derived from the site salts (never stored). */
		private static function crypto_key() {
			return hash( 'sha256', wp_salt( 'auth' ) . 'lumi-sentinelle-lite-v1', true );
		}

		/**
		 * Encrypts the Wordfence API key before saving it.
		 *
		 * @param string $plain Clear text.
		 * @return string
		 */
		public static function encrypt( $plain ) {
			$k = self::crypto_key();
			if ( function_exists( 'sodium_crypto_secretbox' ) ) {
				$n = random_bytes( SODIUM_CRYPTO_SECRETBOX_NONCEBYTES );
				return 's1:' . base64_encode( $n . sodium_crypto_secretbox( (string) $plain, $n, $k ) ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode -- storage encoding of an encrypted value, not obfuscation.
			}
			$iv  = random_bytes( 12 );
			$tag = '';
			$c   = openssl_encrypt( (string) $plain, 'aes-256-gcm', $k, OPENSSL_RAW_DATA, $iv, $tag );
			return 'o1:' . base64_encode( $iv . $tag . $c ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode -- storage encoding of an encrypted value, not obfuscation.
		}

		/**
		 * Decrypts the stored key ('' if unreadable, e.g. salts changed).
		 *
		 * @param string $code Stored value.
		 * @return string
		 */
		public static function decrypt( $code ) {
			$k    = self::crypto_key();
			$code = (string) $code;
			if ( 0 === strpos( $code, 's1:' ) && function_exists( 'sodium_crypto_secretbox_open' ) ) {
				$b = base64_decode( substr( $code, 3 ), true ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- see encrypt().
				if ( false === $b || strlen( $b ) <= SODIUM_CRYPTO_SECRETBOX_NONCEBYTES ) {
					return '';
				}
				$x = sodium_crypto_secretbox_open( substr( $b, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES ), substr( $b, 0, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES ), $k );
				return false === $x ? '' : $x;
			}
			if ( 0 === strpos( $code, 'o1:' ) ) {
				$b = base64_decode( substr( $code, 3 ), true ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- see encrypt().
				if ( false === $b || strlen( $b ) < 29 ) {
					return '';
				}
				$x = openssl_decrypt( substr( $b, 28 ), 'aes-256-gcm', $k, OPENSSL_RAW_DATA, substr( $b, 0, 12 ), substr( $b, 12, 16 ) );
				return false === $x ? '' : $x;
			}
			return '';
		}

		/** Saved state (results, known admins, alerts already sent). */
		public static function state() {
			$e = get_option( self::STATE, array() );
			return is_array( $e ) ? $e : array();
		}

		/* =====================================================================
		 * 3. The daily check (read-only)
		 * ===================================================================== */

		/** Cron entry point: check, then email what is new. */
		public static function daily_check() {
			self::check( true );
		}

		/**
		 * Runs all checks.
		 *
		 * @param bool $send_mail Email new problems (false for the "Run now" button).
		 * @return array Results.
		 */
		public static function check( $send_mail ) {
			if ( ! self::take_lock() ) {
				return array( 'busy' => true );
			}
			try {
				return self::check_locked( $send_mail );
			} finally {
				delete_option( self::LOCK );
			}
		}

		/** One check at a time (a stale lock expires after 10 minutes). */
		public static function take_lock() {
			$now = time();
			if ( add_option( self::LOCK, $now, '', false ) ) {
				return true;
			}
			$t = (int) get_option( self::LOCK, 0 );
			if ( $now - $t > 600 ) {
				update_option( self::LOCK, $now, false );
				return true;
			}
			return false;
		}

		/**
		 * The checks themselves.
		 *
		 * @param bool $send_mail Email new problems.
		 * @return array
		 */
		private static function check_locked( $send_mail ) {
			if ( function_exists( 'set_time_limit' ) ) {
				@set_time_limit( 300 ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, Squiz.PHP.DiscouragedFunctions.Discouraged -- the vulnerability list can take a minute to download; may be disabled by the host; the check then keeps the host limit.
			}
			wp_raise_memory_limit( 'cron' );
			self::delete_leftover_tmp();
			$start = microtime( true );
			$s     = self::settings();
			$state = self::state();
			$inv   = self::inventory();
			$res   = array(
				'time'      => time(),
				'online'    => $s['consent'],
				'admins'    => self::check_admins( $state ),
				'hardening' => self::check_hardening( $inv ),
				'gone'      => array(),
			);
			foreach ( (array) ( $state['problems'] ?? array() ) as $id => $p ) {
				if ( preg_match( '#^plugin:(?:modified|extra):([^/]+)/#', (string) $id, $m ) && ! isset( $inv['plugins'][ $m[1] ] ) ) {
					$res['gone'][ $m[1] ] = true;
				}
			}
			if ( ! isset( $state['known_admins'] ) ) {
				$state['known_admins'] = $res['admins']['current'];
			}
			if ( $s['consent'] ) {
				$res['core']    = self::check_core( $inv['core'] );
				$res['plugins'] = self::check_plugins( $inv, microtime( true ), $state );
				if ( isset( $res['plugins']['cursor'] ) ) {
					$state['cursor'] = (int) $res['plugins']['cursor'];
				}
				$key         = self::decrypt( $s['wf_key'] );
				$kev         = self::kev_ids();
				$res['kev']  = is_array( $kev ) ? 'ok' : 'unavailable';
				$prev        = isset( $state['last']['vuln'] ) && is_array( $state['last']['vuln'] ) ? $state['last']['vuln'] : array();
				if ( '' !== $s['wf_key'] && '' === $key ) {
					$res['vuln'] = array(
						'status' => 'key_unreadable',
						'list'   => array(),
					);
				} elseif ( ! $send_mail && 'ok' === ( $prev['status'] ?? '' ) && time() - (int) ( $prev['at'] ?? 0 ) < self::WF_REUSE_S ) {
					// Manual check: do not download the big list again within the hour.
					$res['vuln']           = $prev;
					$res['vuln']['reused'] = true;
				} else {
					$res['vuln']       = self::check_vulns( $inv, $key, is_array( $kev ) ? $kev : array() );
					$res['vuln']['at'] = time();
				}
			}
			$problems = self::problems( $res, $inv );
			// A source that could not be read today keeps yesterday's problems (no false "solved", no repeated email).
			$previous = isset( $state['problems'] ) && is_array( $state['problems'] ) ? $state['problems'] : array();
			foreach ( $previous as $id => $p ) {
				if ( ! isset( $problems[ $id ] ) && ! self::evaluated( (string) $id, $res ) ) {
					$problems[ $id ] = $p;
				}
			}
			$problems         = self::sort_problems( $problems );
			$res['count']     = count( $problems );
			$state['last']     = $res;
			$state['problems'] = $problems;
			$sent              = isset( $state['sent'] ) && is_array( $state['sent'] ) ? $state['sent'] : array();
			$rank              = array(
				'info'      => 0,
				'important' => 1,
				'urgent'    => 2,
			);
			$new               = array();
			foreach ( $problems as $id => $p ) {
				$before = isset( $sent[ $id ]['level'] ) ? $rank[ $sent[ $id ]['level'] ] ?? 0 : -1;
				// New, or worse than when it was emailed (e.g. now in the KEV catalog).
				if ( 'info' !== $p['level'] && $rank[ $p['level'] ] > $before ) {
					$new[ $id ] = $p;
				}
			}
			if ( $send_mail && $new ) {
				if ( self::send_alert( $new, $problems ) ) {
					foreach ( $new as $id => $p ) {
						$sent[ $id ] = array(
							't'     => time(),
							'level' => $p['level'],
						);
					}
				}
			}
			// Forget alerts that are solved, so they are emailed again if they come back.
			$state['sent'] = array_intersect_key( $sent, $problems );
			update_option( self::STATE, $state, false );
			self::log( sprintf( 'Check done: %d problem(s), %d new.', count( $problems ), count( $new ) ) );
			return $res;
		}

		/**
		 * Was the source of this problem really checked in this run?
		 *
		 * @param string $id  Problem id.
		 * @param array  $res Results.
		 * @return bool
		 */
		public static function evaluated( $id, array $res ) {
			if ( empty( $res['online'] ) ) {
				return true; // Online checks turned off: online problems are dropped, not kept forever.
			}
			if ( 0 === strpos( $id, 'vuln:' ) ) {
				return 'ok' === ( $res['vuln']['status'] ?? '' );
			}
			if ( 0 === strpos( $id, 'core:' ) ) {
				return 'ok' === ( $res['core']['status'] ?? '' );
			}
			if ( preg_match( '#^plugin:(?:modified|extra):([^/]+)/#', $id, $m ) ) {
				return in_array( $m[1], (array) ( $res['plugins']['checked'] ?? array() ), true ) || ! isset( $res['plugins'] ) || ! empty( $res['gone'][ $m[1] ] );
			}
			return true; // Administrators and settings are read locally on every run.
		}

		/**
		 * Urgent first, then important, then to review.
		 *
		 * @param array $p Problems.
		 * @return array
		 */
		public static function sort_problems( array $p ) {
			return $p;
		}

		/** Deletes our temporary feed files left by a check killed by the host. */
		public static function delete_leftover_tmp() {
			foreach ( (array) glob( trailingslashit( get_temp_dir() ) . '*lumi-sentinelle-lite-feed*' ) as $f ) {
				self::delete_tmp( $f );
			}
		}

		/** Installed core, plugins and themes. */
		public static function inventory() {
			if ( ! function_exists( 'get_plugins' ) ) {
				require_once ABSPATH . 'wp-admin/includes/plugin.php';
			}
			$plugins = array();
			foreach ( (array) get_plugins() as $file => $info ) {
				$slug             = false === strpos( $file, '/' ) ? basename( $file, '.php' ) : dirname( $file );
				$plugins[ $slug ] = array(
					'file'    => $file,
					'name'    => isset( $info['Name'] ) ? (string) $info['Name'] : $slug,
					'version' => isset( $info['Version'] ) ? (string) $info['Version'] : '',
					'active'  => is_plugin_active( $file ),
				);
			}
			$themes = array();
			$active = array( (string) get_stylesheet(), (string) get_template() );
			foreach ( (array) wp_get_themes() as $slug => $t ) {
				$themes[ (string) $slug ] = array(
					'name'    => (string) $t->get( 'Name' ),
					'version' => (string) $t->get( 'Version' ),
					'active'  => in_array( (string) $slug, $active, true ),
				);
			}
			return array(
				'core'    => (string) get_bloginfo( 'version' ),
				'plugins' => $plugins,
				'themes'  => $themes,
			);
		}

		/* ---------- 3a. Known vulnerabilities (Wordfence Intelligence, user's own free key) ---------- */

		/**
		 * Downloads the Wordfence scanner feed with the site owner's key and keeps the records that hit an installed version.
		 *
		 * @param array  $inv Inventory.
		 * @param string $key Wordfence API key ('' = not set).
		 * @param array  $kev Set of exploited CVE ids (keys).
		 * @return array
		 */
		public static function check_vulns( array $inv, $key, array $kev ) {
			if ( '' === (string) $key ) {
				return array(
					'status' => 'no_key',
					'list'   => array(),
				);
			}
			if ( ! function_exists( 'wp_tempnam' ) ) {
				require_once ABSPATH . 'wp-admin/includes/file.php';
			}
			$tmp = wp_tempnam( 'lumi-sentinelle-lite-feed' );
			$r   = wp_remote_get(
				self::URL_WF,
				array(
					'timeout'             => 45,
					'user-agent'          => self::UA,
					'stream'              => true,
					'filename'            => $tmp,
					'limit_response_size' => self::MAX_FEED,
					'headers'             => array(
						'Authorization' => 'Bearer ' . $key,
						'Accept'        => 'application/json',
					),
				)
			);
			$code = is_wp_error( $r ) ? 0 : (int) wp_remote_retrieve_response_code( $r );
			if ( 200 !== $code ) {
				self::delete_tmp( $tmp );
				$detail = is_wp_error( $r ) ? self::clean_text( $r->get_error_message() ) : 'HTTP ' . $code;
				$retry  = is_wp_error( $r ) ? '' : self::clean_text( (string) wp_remote_retrieve_header( $r, 'retry-after' ) );
				if ( '' !== $retry ) {
					$detail .= ', Retry-After: ' . mb_substr( $retry, 0, 40 );
				}
				self::log( 'Wordfence feed unavailable (' . $detail . ').' );
				if ( 401 === $code || 403 === $code ) {
					$status = 'bad_key';
				} elseif ( 429 === $code ) {
					$status = 'rate_limited';
				} else {
					$status = 'unavailable';
				}
				return array(
					'status' => $status,
					'detail' => $detail,
					'list'   => array(),
				);
			}
			$size  = (int) filesize( $tmp );
			$count = 0;
			$stats = array();
			$list  = $size < self::MAX_FEED ? self::search_feed( $tmp, $inv, $kev, $count, $stats ) : array();
			self::delete_tmp( $tmp );
			if ( $size >= self::MAX_FEED || $count < 1 ) {
				// Cut or empty list: never say "checked" on a partial list.
				self::log( 'Wordfence feed unreadable (' . $size . ' bytes, ' . $count . ' records).' );
				return array(
					'status' => 'unavailable',
					'detail' => sprintf( 'empty or truncated list: %d bytes, %d records', $size, $count ),
					'list'   => array(),
				);
			}
			return array(
				'status'    => 'ok',
				'records'   => $count,
				'cve_field' => (int) ( $stats['field'] ?? 0 ),
				'cve_any'   => (int) ( $stats['any'] ?? 0 ),
				'list'      => $list,
			);
		}

		/**
		 * Only deletion allowed: our own temporary file.
		 *
		 * @param string $tmp Path.
		 */
		private static function delete_tmp( $tmp ) {
			if ( is_string( $tmp ) && false !== strpos( basename( $tmp ), 'lumi-sentinelle-lite-feed' ) && is_file( $tmp ) ) {
				wp_delete_file( $tmp );
			}
		}

		/**
		 * Reads the (large) feed piece by piece and decodes only records that mention installed software.
		 *
		 * @param string $file Feed file.
		 * @param array  $inv  Inventory.
		 * @param array  $kev  Exploited CVE set.
		 * @param int    $count Output: records read.
		 * @return array
		 */
		public static function search_feed( $file, array $inv, array $kev, &$count = 0, &$cve_stats = array() ) {
			$cve_stats = array(
				'field' => 0,
				'any'   => 0,
			);
			$wanted = self::wanted( $inv );
			$all    = array_merge( array_keys( $wanted['plugin'] ), array_keys( $wanted['theme'] ), array( 'wordpress' ) );
			$found  = array();
			$count = self::each_json_record(
				$file,
				function ( $raw ) use ( $wanted, $all, $inv, $kev, &$found, &$cve_stats ) {
					// Diagnostic: how many records carry a CVE id (needed to match the KEV catalog).
					if ( preg_match( '/"cve"\s*:\s*"CVE-\d{4}-\d{4,}"/', $raw ) ) {
						++$cve_stats['field'];
					}
					if ( preg_match( '/CVE-\d{4}-\d{4,}/', $raw ) ) {
						++$cve_stats['any'];
					}
					if ( ! preg_match_all( '/"slug"\s*:\s*"((?:[^"\\\\]|\\\\.)*)"/', $raw, $m ) ) {
						return;
					}
					if ( ! array_intersect( array_map( 'stripcslashes', $m[1] ), $all ) ) {
						return;
					}
					self::examine_record( json_decode( $raw, true ), md5( $raw ), $wanted, $inv, $kev, $found );
				}
			);
			ksort( $found );
			return $found;
		}

		/**
		 * Installed versions by type.
		 *
		 * @param array $inv Inventory.
		 * @return array
		 */
		public static function wanted( array $inv ) {
			$w = array(
				'core'   => array( 'wordpress' => $inv['core'] ),
				'plugin' => array(),
				'theme'  => array(),
			);
			foreach ( $inv['plugins'] as $slug => $p ) {
				$w['plugin'][ (string) $slug ] = $p['version'];
			}
			foreach ( $inv['themes'] as $slug => $t ) {
				$w['theme'][ (string) $slug ] = $t['version'];
			}
			return $w;
		}

		/**
		 * Adds a record to $found if it affects an installed version today.
		 *
		 * @param mixed  $f      Decoded record.
		 * @param string $alt_id Fallback id.
		 * @param array  $wanted Installed versions.
		 * @param array  $inv    Inventory.
		 * @param array  $kev    Exploited CVE set.
		 * @param array  $found  Output.
		 */
		public static function examine_record( $f, $alt_id, array $wanted, array $inv, array $kev, array &$found ) {
			if ( ! is_array( $f ) || empty( $f['software'] ) || ! is_array( $f['software'] ) || ! empty( $f['informational'] ) ) {
				return;
			}
			$cves = self::record_cves( $f );
			foreach ( $f['software'] as $sw ) {
				if ( ! is_array( $sw ) ) {
					continue;
				}
				$type = isset( $sw['type'] ) ? (string) $sw['type'] : '';
				$slug = isset( $sw['slug'] ) ? (string) $sw['slug'] : '';
				if ( ! isset( $wanted[ $type ][ $slug ] ) ) {
					continue;
				}
				$v = $wanted[ $type ][ $slug ];
				if ( ! self::version_affected( $v, isset( $sw['affected_versions'] ) ? (array) $sw['affected_versions'] : array() ) ) {
					continue;
				}
				if ( 'plugin' === $type ) {
					$active = ! empty( $inv['plugins'][ $slug ]['active'] );
				} elseif ( 'theme' === $type ) {
					$active = ! empty( $inv['themes'][ $slug ]['active'] );
				} else {
					$active = true;
				}
				$id           = isset( $f['id'] ) && is_scalar( $f['id'] ) ? substr( (string) $f['id'], 0, 64 ) : $alt_id;
				$found[ $type . ':' . $slug . ':' . $id ] = array(
					'type'    => $type,
					'slug'    => $slug,
					'version' => $v,
					'title'   => isset( $f['title'] ) && is_scalar( $f['title'] ) ? self::clean_text( $f['title'] ) : '',
					'patched' => ! empty( $sw['patched'] ),
					'fixed'   => isset( $sw['patched_versions'] ) ? array_slice( array_map( 'strval', array_filter( (array) $sw['patched_versions'], 'is_scalar' ) ), 0, 5 ) : array(),
					'active'  => $active,
					'link'    => self::record_link( $f ),
					'rights'  => self::record_rights( $f ),
					'cves'    => $cves,
					'kev'     => (bool) array_intersect_key( array_flip( $cves ), $kev ),
				);
			}
		}

		/**
		 * CVE ids of a record: "cve" field when present, else CVE ids found in the references.
		 *
		 * @param array $f Record.
		 * @return string[]
		 */
		public static function record_cves( array $f ) {
			$out = array();
			if ( isset( $f['cve'] ) && is_string( $f['cve'] ) && preg_match( '/^CVE-\d{4}-\d{4,}$/D', $f['cve'] ) ) {
				$out[] = $f['cve'];
			}
			foreach ( array_slice( (array) ( $f['references'] ?? array() ), 0, 20 ) as $u ) {
				if ( is_string( $u ) && preg_match_all( '/CVE-\d{4}-\d{4,}/', $u, $m ) ) {
					$out = array_merge( $out, $m[0] );
				}
			}
			return array_values( array_unique( $out ) );
		}

		/**
		 * Text from the feed: valid UTF-8, no control characters, 300 characters max (escaped on output).
		 *
		 * @param mixed $t Text.
		 * @return string
		 */
		public static function clean_text( $t ) {
			$t = (string) $t;
			if ( ! mb_check_encoding( $t, 'UTF-8' ) ) {
				return '';
			}
			return mb_substr( trim( (string) preg_replace( '/[\x00-\x1F\x7F]+/', ' ', $t ) ), 0, 300 );
		}

		/**
		 * Link to the record: the Wordfence page when present, else the first https reference.
		 *
		 * @param array $f Record.
		 * @return string
		 */
		public static function record_link( array $f ) {
			$refs = isset( $f['references'] ) ? (array) $f['references'] : array();
			foreach ( $refs as $u ) {
				if ( is_string( $u ) && preg_match( '#^https?://www\.wordfence\.com/threat-intel/#i', $u ) ) {
					return (string) preg_replace( '#^http://#i', 'https://', $u );
				}
			}
			if ( isset( $f['id'] ) && is_string( $f['id'] ) && preg_match( '/^[A-Za-z0-9-]{1,64}$/D', $f['id'] ) ) {
				return 'https://www.wordfence.com/threat-intel/vulnerabilities/id/' . $f['id'];
			}
			foreach ( $refs as $u ) {
				if ( is_string( $u ) && preg_match( '#^https://#i', $u ) ) {
					return $u;
				}
			}
			return '';
		}

		/**
		 * Copyright notices of a record (Defiant, MITRE...): [ notice, license text, license url ].
		 * The Wordfence Intelligence terms ask to reproduce the copyright designation and the license with each copy.
		 *
		 * @param array $f Record.
		 * @return array
		 */
		public static function record_rights( array $f ) {
			$out = array();
			$c   = isset( $f['copyrights'] ) && is_array( $f['copyrights'] ) ? $f['copyrights'] : array();
			if ( isset( $c['message'] ) && is_string( $c['message'] ) && '' !== self::clean_text( $c['message'] ) ) {
				$out[] = array( self::clean_text( $c['message'] ), '', '' );
			}
			foreach ( $c as $v ) {
				if ( ! is_array( $v ) || ! isset( $v['notice'] ) || ! is_string( $v['notice'] ) ) {
					continue;
				}
				$notice = self::clean_text( $v['notice'] );
				if ( '' === $notice ) {
					continue;
				}
				$lic   = isset( $v['license'] ) && is_string( $v['license'] ) && mb_check_encoding( $v['license'], 'UTF-8' ) ? trim( (string) preg_replace( '/[\x00-\x1F\x7F]+/', ' ', mb_substr( $v['license'], 0, 20000 ) ) ) : '';
				$url   = isset( $v['license_url'] ) && is_string( $v['license_url'] ) && preg_match( '#^https://#i', $v['license_url'] ) ? $v['license_url'] : '';
				$out[] = array( $notice, $lic, $url );
			}
			return array_slice( $out, 0, 6 );
		}

		/**
		 * Is a version inside one of the affected ranges? "*" = no limit.
		 *
		 * @param string $version Installed version.
		 * @param array  $ranges  Ranges from the feed.
		 * @return bool
		 */
		public static function version_affected( $version, array $ranges ) {
			$version = self::norm_version( $version );
			if ( '' === $version ) {
				return false;
			}
			foreach ( $ranges as $r ) {
				if ( ! is_array( $r ) ) {
					continue;
				}
				$from    = isset( $r['from_version'] ) && is_scalar( $r['from_version'] ) ? self::norm_version( $r['from_version'] ) : '*';
				$to      = isset( $r['to_version'] ) && is_scalar( $r['to_version'] ) ? self::norm_version( $r['to_version'] ) : '*';
				$from_ok = '*' === $from || version_compare( $version, $from, ! empty( $r['from_inclusive'] ) ? '>=' : '>' );
				$to_ok   = '*' === $to || version_compare( $version, $to, ! empty( $r['to_inclusive'] ) ? '<=' : '<' );
				if ( $from_ok && $to_ok ) {
					return true;
				}
			}
			return false;
		}

		/**
		 * "5.0.0" and "5.0" are the same version for version_compare().
		 *
		 * @param mixed $v Version.
		 * @return string
		 */
		public static function norm_version( $v ) {
			$v = trim( (string) $v );
			if ( '*' === $v || '' === $v ) {
				return $v;
			}
			while ( preg_match( '/^\d+(\.\d+)*\.0$/', $v ) && substr_count( $v, '.' ) > 0 ) {
				$v = substr( $v, 0, -2 );
			}
			return $v;
		}

		/**
		 * Streaming reader for a big JSON object { "id": {...}, ... }: calls $cb( raw record ) for each value.
		 * Memory: one record + one 64 KB chunk, whatever the file size.
		 *
		 * @param string   $file Path.
		 * @param callable $cb   Callback.
		 * @return int Records seen.
		 */
		public static function each_json_record( $file, callable $cb ) {
			// Streaming read in 64 KB chunks: WP_Filesystem can only read a whole file at once (memory).
			$h = fopen( $file, 'rb' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- read-only stream of our own temporary file.
			if ( ! $h ) {
				return 0;
			}
			$depth  = 0;
			$in_str = false;
			$esc    = false;
			$rec    = '';
			$n      = 0;
			$begin  = -1;
			while ( ! feof( $h ) ) {
				$chunk = fread( $h, 65536 ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread -- see fopen above.
				if ( false === $chunk || '' === $chunk ) {
					break;
				}
				$len  = strlen( $chunk );
				$i    = 0;
				$keep = 0;
				while ( $i < $len ) {
					if ( $in_str ) {
						if ( $esc ) {
							$esc = false;
							++$i;
							continue;
						}
						$i += strcspn( $chunk, "\"\\", $i );
						if ( $i >= $len ) {
							break;
						}
						if ( '\\' === $chunk[ $i ] ) {
							if ( $i + 1 >= $len ) {
								$esc = true;
								++$i;
								break;
							}
							$i += 2;
							continue;
						}
						$in_str = false;
						++$i;
						continue;
					}
					$i += strcspn( $chunk, '{}[]"', $i );
					if ( $i >= $len ) {
						break;
					}
					$c = $chunk[ $i ];
					if ( '"' === $c ) {
						$in_str = true;
					} elseif ( '{' === $c || '[' === $c ) {
						++$depth;
						if ( 2 === $depth ) {
							$begin = $i;
							$keep  = $i;
							$rec   = '';
						}
					} else {
						if ( 2 === $depth && $begin >= 0 ) {
							$rec .= substr( $chunk, $keep, $i - $keep + 1 );
							$cb( $rec );
							++$n;
							$rec   = '';
							$begin = -1;
						}
						--$depth;
					}
					++$i;
				}
				if ( $depth >= 2 && $begin >= 0 ) {
					$rec .= substr( $chunk, $keep );
				}
			}
			fclose( $h ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- closes the stream opened above.
			return $n;
		}

		/**
		 * Exploited CVE ids from the CISA KEV catalog (CC0), as array keys; null if unavailable (never blocking).
		 *
		 * @return array|null
		 */
		public static function kev_ids() {
			$r = wp_remote_get(
				self::URL_KEV,
				array(
					'timeout'             => 20,
					'user-agent'          => self::UA,
					'limit_response_size' => self::MAX_KEV,
				)
			);
			if ( is_wp_error( $r ) || 200 !== (int) wp_remote_retrieve_response_code( $r ) ) {
				self::log( 'CISA KEV catalog unavailable: sorting without it.' );
				return null;
			}
			$d = json_decode( (string) wp_remote_retrieve_body( $r ), true );
			if ( ! is_array( $d ) || empty( $d['vulnerabilities'] ) || ! is_array( $d['vulnerabilities'] ) ) {
				return null;
			}
			$ids = array();
			foreach ( $d['vulnerabilities'] as $v ) {
				if ( is_array( $v ) && isset( $v['cveID'] ) && is_string( $v['cveID'] ) && preg_match( '/^CVE-\d{4}-\d{4,}$/D', $v['cveID'] ) ) {
					$ids[ $v['cveID'] ] = true;
				}
			}
			return $ids ? $ids : null;
		}

		/* ---------- 3b. WordPress core files (official WordPress.org checksums) ---------- */

		/**
		 * Compares core files with the official checksums (site language OR en_US, both official).
		 *
		 * @param string $version WordPress version.
		 * @return array
		 */
		public static function check_core( $version ) {
			if ( ! function_exists( 'get_core_checksums' ) ) {
				require_once ABSPATH . 'wp-admin/includes/update.php';
			}
			$lists = array();
			foreach ( array_unique( array( get_locale(), 'en_US' ) ) as $l ) {
				$x = get_core_checksums( $version, $l );
				if ( is_array( $x ) && $x ) {
					$lists[ $l ] = $x;
				}
			}
			if ( ! $lists ) {
				return array( 'status' => 'unavailable' );
			}
			$good     = array();
			$everyw   = null;
			foreach ( $lists as $x ) {
				foreach ( $x as $f => $md5 ) {
					$good[ $f ][] = $md5;
				}
				$everyw = null === $everyw ? array_keys( $x ) : array_values( array_intersect( $everyw, array_keys( $x ) ) );
			}
			$everyw   = array_flip( $everyw );
			$modified = array();
			$missing  = array();
			foreach ( $good as $f => $sums ) {
				if ( ! self::core_file_watched( $f ) ) {
					continue;
				}
				$path = ABSPATH . $f;
				if ( ! is_file( $path ) ) {
					if ( isset( $everyw[ $f ] ) ) {
						$missing[] = $f;
					}
				} elseif ( ! in_array( md5_file( $path ), $sums, true ) ) {
					$modified[] = $f;
				}
			}
			$unknown = array();
			foreach ( array( 'wp-admin', 'wp-includes' ) as $dir ) {
				foreach ( self::php_files( ABSPATH . $dir, 20000 ) as $abs ) {
					$rel = str_replace( '\\', '/', $dir . substr( $abs, strlen( ABSPATH . $dir ) ) );
					if ( ! isset( $good[ $rel ] ) ) {
						$unknown[] = $rel;
					}
				}
			}
			sort( $modified );
			sort( $missing );
			sort( $unknown );
			return array(
				'status'   => 'ok',
				'modified' => array_slice( $modified, 0, 50 ),
				'missing'  => array_slice( $missing, 0, 50 ),
				'unknown'  => array_slice( $unknown, 0, 50 ),
			);
		}

		/**
		 * Like WP-CLI: wp-config.php, .htaccess, .maintenance and wp-content/ are not compared.
		 *
		 * @param string $f Relative path.
		 * @return bool
		 */
		public static function core_file_watched( $f ) {
			return 1 !== preg_match( '/^(\.htaccess$|\.maintenance$|wp-config\.php$|wp-content\/)/', $f );
		}

		/**
		 * PHP files in a folder (recursive, capped).
		 *
		 * @param string $dir Folder.
		 * @param int    $max Cap.
		 * @return string[]
		 */
		private static function php_files( $dir, $max ) {
			$list = array();
			if ( ! is_dir( $dir ) ) {
				return $list;
			}
			$it = new RecursiveIteratorIterator( new RecursiveDirectoryIterator( $dir, FilesystemIterator::SKIP_DOTS ) );
			foreach ( $it as $f ) {
				if ( $f->isFile() && preg_match( '/\.(php|phtml|php\d)$/i', $f->getFilename() ) ) {
					$list[] = $f->getPathname();
					if ( count( $list ) >= $max ) {
						break;
					}
				}
			}
			return $list;
		}

		/* ---------- 3c. Plugins from WordPress.org (official checksums) ---------- */

		/**
		 * Compares plugin files with the WordPress.org checksums; resumes where the previous run stopped.
		 *
		 * @param array $inv   Inventory.
		 * @param float $start Start time.
		 * @param array $state State (cursor).
		 * @return array
		 */
		public static function check_plugins( array $inv, $start, array $state ) {
			$res   = array(
				'checked'   => array(),
				'unchecked' => array(),
				'errors'    => array(),
				'modified'  => array(),
				'extra'     => array(),
				'later'     => array(),
			);
			$base  = WP_PLUGIN_DIR;
			$slugs = array_keys( $inv['plugins'] );
			$n     = count( $slugs );
			$from  = ( $n && isset( $state['cursor'] ) ) ? ( (int) $state['cursor'] % $n ) : 0;
			$order = array_merge( array_slice( $slugs, $from ), array_slice( $slugs, 0, $from ) );
			foreach ( $order as $i => $slug ) {
				$p = $inv['plugins'][ $slug ];
				if ( $i > 0 && microtime( true ) - $start > self::BUDGET_S - 15 ) {
					if ( ! $res['later'] ) {
						$res['cursor'] = ( $from + $i ) % $n;
					}
					$res['later'][] = $slug;
					continue;
				}
				if ( false === strpos( $p['file'], '/' ) || '' === $p['version'] ) {
					$res['unchecked'][] = $slug;
					continue;
				}
				$r    = wp_remote_get( self::URL_CHK_EXT . rawurlencode( $slug ) . '/' . rawurlencode( $p['version'] ) . '.json',
					array(
						'timeout'    => 15,
						'user-agent' => self::UA,
					)
				);
				$code = is_wp_error( $r ) ? 0 : (int) wp_remote_retrieve_response_code( $r );
				if ( 404 === $code ) {
					$res['unchecked'][] = $slug; // Not on WordPress.org (premium or custom plugin).
					continue;
				}
				if ( 200 !== $code ) {
					$res['errors'][] = $slug;
					continue;
				}
				$j = json_decode( (string) wp_remote_retrieve_body( $r ), true );
				if ( ! is_array( $j ) || empty( $j['files'] ) || ! is_array( $j['files'] ) ) {
					$res['unchecked'][] = $slug;
					continue;
				}
				$dir = $base . '/' . $slug;
				foreach ( $j['files'] as $f => $sums ) {
					$f = (string) $f;
					if ( false !== strpos( $f, '..' ) || 0 === strpos( $f, '/' ) ) {
						continue;
					}
					$path = $dir . '/' . $f;
					if ( is_file( $path ) && ! self::sum_ok( $path, (array) $sums ) ) {
						$res['modified'][] = $slug . '/' . $f;
					}
				}
				foreach ( self::php_files( $dir, 5000 ) as $abs ) {
					$rel = str_replace( '\\', '/', substr( $abs, strlen( $dir ) + 1 ) );
					if ( ! isset( $j['files'][ $rel ] ) ) {
						$res['extra'][] = $slug . '/' . $rel;
					}
				}
				$res['checked'][] = $slug;
			}
			if ( ! $res['later'] ) {
				$res['cursor'] = 0;
			}
			$res['modified'] = array_slice( $res['modified'], 0, 50 );
			$res['extra']    = array_slice( $res['extra'], 0, 50 );
			return $res;
		}

		/**
		 * File matches one of the official sums (sha256 preferred).
		 *
		 * @param string $path File.
		 * @param array  $s    Sums.
		 * @return bool
		 */
		public static function sum_ok( $path, array $s ) {
			if ( isset( $s['sha256'] ) ) {
				return in_array( hash_file( 'sha256', $path ), (array) $s['sha256'], true );
			}
			if ( isset( $s['md5'] ) ) {
				return in_array( md5_file( $path ), (array) $s['md5'], true );
			}
			return true;
		}

		/* ---------- 3d. Administrator accounts ---------- */

		/**
		 * Administrators now, and those not yet accepted.
		 *
		 * @param array $state State.
		 * @return array
		 */
		public static function check_admins( array $state ) {
			$current = array();
			foreach ( (array) get_users(
				array(
					'capability' => 'manage_options',
					'fields'     => array( 'ID', 'user_login' ),
				)
			) as $u ) {
				$current[ (string) $u->ID ] = (string) $u->user_login;
			}
			$known = isset( $state['known_admins'] ) && is_array( $state['known_admins'] ) ? $state['known_admins'] : $current;
			return array(
				'current' => $current,
				'new'     => array_diff_key( $current, $known ),
			);
		}

		/** "I know these administrators" button. */
		public static function accept_admins() {
			if ( ! current_user_can( 'manage_options' ) ) {
				wp_die( esc_html__( 'Not allowed.', 'lumi-sentinelle-lite' ) );
			}
			check_admin_referer( 'lumi_sentinelle_lite_admins_ok' );
			$state                 = self::state();
			$state['known_admins'] = self::check_admins( array() )['current'];
			if ( isset( $state['problems'] ) && is_array( $state['problems'] ) ) {
				foreach ( array_keys( $state['problems'] ) as $id ) {
					if ( 0 === strpos( $id, 'admin:' ) ) {
						unset( $state['problems'][ $id ] );
					}
				}
			}
			update_option( self::STATE, $state, false );
			$who = wp_get_current_user();
			self::log( 'New administrators accepted by ' . sanitize_user( $who->user_login ) . '.' );
			wp_safe_redirect( self::page_url( 'admins_ok' ) );
			exit;
		}

		/* ---------- 3e. Risky settings (read-only) ---------- */

		/**
		 * Settings worth reviewing.
		 *
		 * @param array $inv Inventory.
		 * @return array key => proof
		 */
		public static function check_hardening( array $inv ) {
			$admins = array();
			foreach ( (array) get_users(
				array(
					'role'   => 'administrator',
					'fields' => array( 'ID', 'user_login' ),
				)
			) as $u ) {
				$admins[] = (string) $u->user_login;
			}
			return self::hardening_from(
				array(
					'DISALLOW_FILE_EDIT' => defined( 'DISALLOW_FILE_EDIT' ) && DISALLOW_FILE_EDIT,
					'DISALLOW_FILE_MODS' => defined( 'DISALLOW_FILE_MODS' ) && DISALLOW_FILE_MODS,
					'WP_DEBUG'           => defined( 'WP_DEBUG' ) && WP_DEBUG,
					'WP_DEBUG_DISPLAY'   => ! defined( 'WP_DEBUG_DISPLAY' ) || WP_DEBUG_DISPLAY,
				),
				$admins,
				PHP_VERSION,
				time()
			);
		}

		/**
		 * Pure function behind check_hardening() (testable).
		 *
		 * @param array  $c      Constants.
		 * @param array  $admins Administrator logins.
		 * @param string $php    PHP version.
		 * @param int    $now    Timestamp.
		 * @return array
		 */
		public static function hardening_from( array $c, array $admins, $php, $now ) {
			$d = array();
			if ( empty( $c['DISALLOW_FILE_EDIT'] ) && empty( $c['DISALLOW_FILE_MODS'] ) ) {
				$d['file_edit'] = 'DISALLOW_FILE_EDIT not set in wp-config.php';
			}
			if ( ! empty( $c['WP_DEBUG'] ) && ! empty( $c['WP_DEBUG_DISPLAY'] ) ) {
				$d['debug_display'] = 'WP_DEBUG = true and WP_DEBUG_DISPLAY = true (or not set)';
			}
			foreach ( $admins as $login ) {
				if ( 'admin' === strtolower( $login ) ) {
					$d['admin_login'] = 'administrator login "' . $login . '"';
				}
			}
			$branch = implode( '.', array_slice( explode( '.', (string) $php ), 0, 2 ) );
			if ( isset( self::PHP_EOL_DATES[ $branch ] ) ) {
				$end = strtotime( self::PHP_EOL_DATES[ $branch ] . ' 23:59:59 UTC' );
				if ( $now > $end ) {
					$d[ 'php_eol:' . $branch ] = 'PHP ' . $php . ', end of security support ' . gmdate( 'Y-m-d', $end ) . ' (php.net)';
				} elseif ( $end - $now < 90 * DAY_IN_SECONDS ) {
					$d[ 'php_soon:' . $branch ] = 'PHP ' . $php . ', end of security support ' . gmdate( 'Y-m-d', $end ) . ' (php.net)';
				}
			}
			return $d;
		}

		/* =====================================================================
		 * 4. Problems (one list, one wording, for the page and the email)
		 * ===================================================================== */

		/**
		 * Turns raw results into problems: id => [ level, text, proof, link, rights ].
		 * Levels: urgent, important, info. Only urgent and important are emailed.
		 *
		 * @param array $res Results.
		 * @param array $inv Inventory.
		 * @return array
		 */
		public static function problems( array $res, array $inv ) {
			$p = array();
			foreach ( (array) ( $res['admins']['new'] ?? array() ) as $id => $login ) {
				$p[ 'admin:' . $id ] = self::problem(
					'urgent',
					/* translators: %s: user login */
					sprintf( __( 'New administrator account: %s. If you did not create it, someone may have taken control of the site.', 'lumi-sentinelle-lite' ), $login ),
					'user ID ' . $id
				);
			}
			if ( isset( $res['core']['status'] ) && 'ok' === $res['core']['status'] ) {
				foreach ( array( 'modified', 'unknown' ) as $k ) {
					foreach ( (array) $res['core'][ $k ] as $f ) {
						$p[ 'core:' . $k . ':' . $f ] = self::problem(
							'urgent',
							'modified' === $k
								/* translators: %s: file path */
								? sprintf( __( 'A WordPress core file was changed: %s.', 'lumi-sentinelle-lite' ), $f )
								/* translators: %s: file path */
								: sprintf( __( 'Unknown PHP file inside WordPress core folders: %s.', 'lumi-sentinelle-lite' ), $f ),
							'official checksums: api.wordpress.org'
						);
					}
				}
				foreach ( (array) $res['core']['missing'] as $f ) {
					/* translators: %s: file path */
					$p[ 'core:missing:' . $f ] = self::problem( 'info', sprintf( __( 'A WordPress core file is missing: %s.', 'lumi-sentinelle-lite' ), $f ), 'official checksums: api.wordpress.org' );
				}
			}
			foreach ( (array) ( $res['plugins']['modified'] ?? array() ) as $f ) {
				/* translators: %s: file path */
				$p[ 'plugin:modified:' . $f ] = self::problem( 'urgent', sprintf( __( 'A plugin file differs from the WordPress.org version: %s.', 'lumi-sentinelle-lite' ), $f ), 'downloads.wordpress.org/plugin-checksums' );
			}
			foreach ( (array) ( $res['plugins']['extra'] ?? array() ) as $f ) {
				/* translators: %s: file path */
				$p[ 'plugin:extra:' . $f ] = self::problem( 'urgent', sprintf( __( 'Unknown PHP file inside a WordPress.org plugin: %s.', 'lumi-sentinelle-lite' ), $f ), 'downloads.wordpress.org/plugin-checksums' );
			}
			foreach ( (array) ( $res['vuln']['list'] ?? array() ) as $id => $v ) {
				$name = self::software_name( $v, $inv );
				if ( $v['kev'] && $v['active'] ) {
					$level = 'urgent';
				} elseif ( $v['active'] ) {
					$level = 'important';
				} else {
					$level = 'info';
				}
				$fix = $v['patched'] && $v['fixed']
					/* translators: %s: version numbers */
					? sprintf( __( 'Fixed in version %s: update it.', 'lumi-sentinelle-lite' ), implode( ', ', $v['fixed'] ) )
					: __( 'No fixed version yet: consider deactivating or replacing it.', 'lumi-sentinelle-lite' );
				$text = sprintf(
					/* translators: 1: plugin/theme name, 2: installed version, 3: vulnerability title */
					__( '%1$s %2$s has a known vulnerability: %3$s.', 'lumi-sentinelle-lite' ),
					$name,
					$v['version'],
					$v['title']
				) . ' ' . $fix;
				if ( $v['kev'] ) {
					$text .= ' ' . __( 'This vulnerability is already being exploited (CISA KEV catalog).', 'lumi-sentinelle-lite' );
				}
				if ( ! $v['active'] ) {
					$text .= ' ' . __( 'It is inactive: delete it if you do not use it.', 'lumi-sentinelle-lite' );
				}
				$p[ 'vuln:' . $id ] = self::problem( $level, $text, implode( ', ', $v['cves'] ), $v['link'], $v['rights'] );
			}
			$htexts = array(
				'file_edit'     => __( 'The theme and plugin file editor is enabled: a stolen admin account can change the site code in two clicks.', 'lumi-sentinelle-lite' ),
				'debug_display' => __( 'Error messages are shown to visitors: they give hints to attackers.', 'lumi-sentinelle-lite' ),
				'admin_login'   => __( 'An administrator account is called "admin": it is the first login robots try.', 'lumi-sentinelle-lite' ),
				'php_eol'       => __( 'This PHP version no longer receives security fixes: ask your host to upgrade it.', 'lumi-sentinelle-lite' ),
				'php_soon'      => __( 'This PHP version will stop receiving security fixes within 90 days.', 'lumi-sentinelle-lite' ),
			);
			foreach ( (array) ( $res['hardening'] ?? array() ) as $k => $proof ) {
				$base = strtok( (string) $k, ':' );
				if ( isset( $htexts[ $base ] ) ) {
					$p[ 'hard:' . $k ] = self::problem( 'info', $htexts[ $base ], (string) $proof );
				}
			}
			uasort(
				$p,
				function ( $a, $b ) {
					$rank = array(
						'urgent'    => 0,
						'important' => 1,
						'info'      => 2,
					);
					return $rank[ $a['level'] ] <=> $rank[ $b['level'] ];
				}
			);
			return self::sort_problems( $p );
		}

		/**
		 * One problem.
		 *
		 * @param string $level  urgent|important|info.
		 * @param string $text   Plain text.
		 * @param string $proof  Technical proof.
		 * @param string $link   Record link.
		 * @param array  $rights Copyright notices.
		 * @return array
		 */
		private static function problem( $level, $text, $proof = '', $link = '', array $rights = array() ) {
			return array(
				'level'  => $level,
				'text'   => (string) $text,
				'proof'  => (string) $proof,
				'link'   => (string) $link,
				'rights' => $rights,
			);
		}

		/**
		 * Human name of the software of a vulnerability.
		 *
		 * @param array $v   Vulnerability.
		 * @param array $inv Inventory.
		 * @return string
		 */
		private static function software_name( array $v, array $inv ) {
			if ( 'plugin' === $v['type'] && isset( $inv['plugins'][ $v['slug'] ] ) ) {
				/* translators: %s: plugin name */
				return sprintf( __( 'Plugin "%s"', 'lumi-sentinelle-lite' ), $inv['plugins'][ $v['slug'] ]['name'] );
			}
			if ( 'theme' === $v['type'] && isset( $inv['themes'][ $v['slug'] ] ) ) {
				/* translators: %s: theme name */
				return sprintf( __( 'Theme "%s"', 'lumi-sentinelle-lite' ), $inv['themes'][ $v['slug'] ]['name'] );
			}
			return 'WordPress';
		}

		/* =====================================================================
		 * 5. Email alert (plain text, to the site's own address only)
		 * ===================================================================== */

		/**
		 * Emails the new problems.
		 *
		 * @param array $new All new urgent/important problems.
		 * @param array $all All current problems.
		 * @return bool
		 */
		public static function send_alert( array $new, array $all ) {
			$site    = wp_specialchars_decode( (string) get_bloginfo( 'name' ), ENT_QUOTES );
			$urgent  = count( array_filter( $new, fn( $x ) => 'urgent' === $x['level'] ) );
			$subject = $urgent
				/* translators: %s: site name */
				? sprintf( __( '[URGENT] Security alert on %s', 'lumi-sentinelle-lite' ), $site )
				/* translators: %s: site name */
				: sprintf( __( 'Security alert on %s', 'lumi-sentinelle-lite' ), $site );
			/* translators: %s: site address */
			$body = sprintf( __( 'Lumi Sentinelle Lite found new points to check on %s:', 'lumi-sentinelle-lite' ), home_url( '/' ) ) . "\n\n";
			$rights = array();
			foreach ( $new as $p ) {
				$body .= '- ' . ( 'urgent' === $p['level'] ? '[URGENT] ' : '' ) . $p['text'] . "\n";
				if ( '' !== $p['proof'] ) {
					$body .= '  ' . __( 'Proof:', 'lumi-sentinelle-lite' ) . ' ' . $p['proof'] . "\n";
				}
				if ( '' !== $p['link'] ) {
					$body .= '  ' . $p['link'] . "\n";
				}
				foreach ( $p['rights'] as $r ) {
					$rights[ $r[0] ] = $r;
				}
			}
			$body .= "\n" . __( 'Nothing was changed on your site. Full list:', 'lumi-sentinelle-lite' ) . ' ' . self::page_url() . "\n";
			/* translators: %d: number of problems */
			$body .= sprintf( _n( '%d point is currently listed.', '%d points are currently listed.', count( $all ), 'lumi-sentinelle-lite' ), count( $all ) ) . "\n";
			$body .= self::attribution_text( $rights );
			return (bool) wp_mail( self::recipient(), $subject, $body );
		}

		/**
		 * Source and license notices (plain text).
		 *
		 * @param array $rights Notices [ notice, license, url ].
		 * @return string
		 */
		public static function attribution_text( array $rights ) {
			$t = '';
			if ( $rights ) {
				$t .= "\n" . __( 'Vulnerability data: Wordfence Intelligence.', 'lumi-sentinelle-lite' ) . "\n";
				foreach ( $rights as $r ) {
					$t .= $r[0] . ( '' !== $r[1] ? ' ' . $r[1] : '' ) . ( '' !== $r[2] ? ' (' . $r[2] . ')' : '' ) . "\n";
				}
			}
			$t .= __( 'Exploited vulnerabilities: CISA KEV catalog (CC0 1.0); no endorsement by CISA.', 'lumi-sentinelle-lite' ) . "\n";
			return $t;
		}

		/* =====================================================================
		 * 6. Admin page
		 * ===================================================================== */

		/** Menu under Tools. */
		public static function menu() {
			add_management_page( 'Lumi Sentinelle Lite', 'Lumi Sentinelle Lite', 'manage_options', self::SLUG, array( __CLASS__, 'page' ) );
		}

		/**
		 * "Settings" link on the Plugins screen.
		 *
		 * @param array $links Links.
		 * @return array
		 */
		public static function action_links( $links ) {
			array_unshift( $links, '<a href="' . esc_url( self::page_url() ) . '">' . esc_html__( 'Settings', 'lumi-sentinelle-lite' ) . '</a>' );
			return $links;
		}

		/**
		 * URL of our page.
		 *
		 * @param string $msg Optional message code.
		 * @return string
		 */
		public static function page_url( $msg = '' ) {
			$u = admin_url( 'tools.php?page=' . self::SLUG );
			return '' === $msg ? $u : add_query_arg( 'lsl_msg', $msg, $u );
		}

		/** The page. */
		public static function page() {
			if ( ! current_user_can( 'manage_options' ) ) {
				return;
			}
			$s        = self::settings();
			$state    = self::state();
			$last     = isset( $state['last'] ) && is_array( $state['last'] ) ? $state['last'] : array();
			$problems = isset( $state['problems'] ) && is_array( $state['problems'] ) ? $state['problems'] : array();
			$msg      = isset( $_GET['lsl_msg'] ) ? sanitize_key( wp_unslash( $_GET['lsl_msg'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- display-only message code.
			$msgs     = array(
				'saved'     => __( 'Settings saved.', 'lumi-sentinelle-lite' ),
				'run'       => __( 'Check done (no email is sent for a manual check).', 'lumi-sentinelle-lite' ),
				'busy'      => __( 'A check is already running. Try again in a minute.', 'lumi-sentinelle-lite' ),
				'admins_ok' => __( 'Administrators accepted.', 'lumi-sentinelle-lite' ),
				'badkey'    => __( 'Settings saved, but the key was NOT saved: it does not look like a Wordfence API key (letters, numbers, dots, dashes; 16 characters or more).', 'lumi-sentinelle-lite' ),
			);
			echo '<div class="wrap"><h1>Lumi Sentinelle Lite</h1>';
			if ( isset( $msgs[ $msg ] ) ) {
				echo '<div class="notice ' . ( 'badkey' === $msg ? 'notice-error' : 'notice-success' ) . '"><p>' . esc_html( $msgs[ $msg ] ) . '</p></div>';
			}
			echo '<p>' . esc_html__( 'A read-only check runs every day at 06:30 (site time). New problems are emailed. Nothing is ever changed, blocked or deleted on your site.', 'lumi-sentinelle-lite' ) . '</p>';
			if ( ! $s['consent'] ) {
				echo '<div class="notice notice-warning inline"><p>' . esc_html__( 'Online checks are off: only administrators and settings are checked. Tick the consent box below to compare your files with WordPress.org and look for known vulnerabilities.', 'lumi-sentinelle-lite' ) . '</p></div>';
			} elseif ( '' === $s['wf_key'] ) {
				echo '<div class="notice notice-warning inline"><p>' . esc_html__( 'No Wordfence Intelligence key: known vulnerabilities are not checked. The key is free (see below).', 'lumi-sentinelle-lite' ) . '</p></div>';
			}

			// Results.
			echo '<h2>' . esc_html__( 'Results', 'lumi-sentinelle-lite' ) . '</h2>';
			if ( ! $last ) {
				echo '<p>' . esc_html__( 'No check yet.', 'lumi-sentinelle-lite' ) . '</p>';
			} else {
				/* translators: %s: date and time */
				echo '<p>' . esc_html( sprintf( __( 'Last check: %s', 'lumi-sentinelle-lite' ), wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), (int) $last['time'] ) ) ) . '</p>';
				echo '<ul>';
				foreach ( self::status_lines( $last ) as $line ) {
					echo '<li>' . esc_html( $line ) . '</li>';
				}
				echo '</ul>';
				if ( ! $problems ) {
					echo '<p><strong>' . esc_html__( 'No problem found.', 'lumi-sentinelle-lite' ) . '</strong></p>';
				} else {
					$labels = array(
						'urgent'    => __( 'Urgent', 'lumi-sentinelle-lite' ),
						'important' => __( 'Important', 'lumi-sentinelle-lite' ),
						'info'      => __( 'To review', 'lumi-sentinelle-lite' ),
					);
					echo '<table class="widefat striped"><thead><tr><th>' . esc_html__( 'Level', 'lumi-sentinelle-lite' ) . '</th><th>' . esc_html__( 'What', 'lumi-sentinelle-lite' ) . '</th><th>' . esc_html__( 'Proof', 'lumi-sentinelle-lite' ) . '</th></tr></thead><tbody>';
					$rights = array();
					foreach ( $problems as $p ) {
						echo '<tr><td>' . esc_html( $labels[ $p['level'] ] ) . '</td><td>' . esc_html( $p['text'] );
						if ( '' !== $p['link'] ) {
							echo ' <a href="' . esc_url( $p['link'] ) . '" target="_blank" rel="noopener noreferrer">' . esc_html__( 'Details', 'lumi-sentinelle-lite' ) . '</a>';
						}
						echo '</td><td><code>' . esc_html( $p['proof'] ) . '</code></td></tr>';
						foreach ( $p['rights'] as $r ) {
							$rights[ $r[0] ] = $r;
						}
					}
					echo '</tbody></table>';
					$has_admins = (bool) array_filter( array_keys( $problems ), fn( $id ) => 0 === strpos( (string) $id, 'admin:' ) );
					if ( $has_admins ) {
						echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" style="margin-top:8px">';
						wp_nonce_field( 'lumi_sentinelle_lite_admins_ok' );
						echo '<input type="hidden" name="action" value="lumi_sentinelle_lite_admins_ok">';
						submit_button( __( 'I know these new administrators', 'lumi-sentinelle-lite' ), 'secondary', 'submit', false );
						echo '</form>';
					}
					self::attribution_html( $rights );
				}
			}
			echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" style="margin-top:12px">';
			wp_nonce_field( 'lumi_sentinelle_lite_run' );
			echo '<input type="hidden" name="action" value="lumi_sentinelle_lite_run">';
			submit_button( __( 'Run the check now', 'lumi-sentinelle-lite' ), 'secondary', 'submit', false );
			echo '</form>';

			// Settings.
			echo '<h2>' . esc_html__( 'Settings', 'lumi-sentinelle-lite' ) . '</h2>';
			echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
			wp_nonce_field( 'lumi_sentinelle_lite_save' );
			echo '<input type="hidden" name="action" value="lumi_sentinelle_lite_save">';
			echo '<table class="form-table" role="presentation"><tbody>';
			echo '<tr><th scope="row">' . esc_html__( 'Online checks', 'lumi-sentinelle-lite' ) . '</th><td><label><input type="checkbox" name="lsl_consent" value="1"' . checked( $s['consent'], true, false ) . '> ';
			echo esc_html__( 'I agree that this site contacts WordPress.org (official checksums), CISA (KEV catalog) and, if a key is set, Wordfence (vulnerability list) at each check. WordPress.org receives your WordPress version, language and site address, and the folder name and version of each plugin. Nothing is sent to the plugin author. Details: readme, "External services".', 'lumi-sentinelle-lite' ) . '</label></td></tr>';
			echo '<tr><th scope="row"><label for="lsl_key">' . esc_html__( 'Wordfence Intelligence API key', 'lumi-sentinelle-lite' ) . '</label></th><td>';
			echo '<input type="password" id="lsl_key" name="lsl_key" class="regular-text" autocomplete="new-password" data-lpignore="true" data-1p-ignore spellcheck="false" value="" placeholder="' . esc_attr( '' !== $s['wf_key'] ? __( 'Key saved (hidden). Paste a new one to replace it.', 'lumi-sentinelle-lite' ) : '' ) . '">';
			if ( '' !== $s['wf_key'] ) {
				echo ' <label><input type="checkbox" name="lsl_key_delete" value="1"> ' . esc_html__( 'Delete the saved key', 'lumi-sentinelle-lite' ) . '</label>';
			}
			echo '<p class="description">' . esc_html__( 'Free: create an account on wordfence.com, then Account > Integrations > create an API key. Keep it private: it is stored encrypted and never shown again.', 'lumi-sentinelle-lite' ) . '</p></td></tr>';
			echo '<tr><th scope="row"><label for="lsl_email">' . esc_html__( 'Alert email', 'lumi-sentinelle-lite' ) . '</label></th><td><input type="email" id="lsl_email" name="lsl_email" class="regular-text" value="' . esc_attr( $s['email'] ) . '" placeholder="' . esc_attr( get_option( 'admin_email' ) ) . '">';
			echo '<p class="description">' . esc_html__( 'Empty = the site administration email address.', 'lumi-sentinelle-lite' ) . '</p></td></tr>';
			echo '</tbody></table>';
			submit_button( __( 'Save', 'lumi-sentinelle-lite' ) );
			echo '</form>';

			// One discreet help link (guideline 11).
			echo '<p style="color:#666">' . esc_html__( 'Need human follow-up or help after an alert?', 'lumi-sentinelle-lite' ) . ' <a href="' . esc_url( self::URL_HELP ) . '" target="_blank" rel="noopener noreferrer">Justin Lorthiois</a></p>';
			echo '</div>';
		}

		/**
		 * Short status lines for the page.
		 *
		 * @param array $last Last results.
		 * @return string[]
		 */
		public static function status_lines( array $last ) {
			$l = array();
			if ( empty( $last['online'] ) ) {
				$l[] = __( 'Online checks: off (consent not given).', 'lumi-sentinelle-lite' );
				return $l;
			}
			$core = $last['core']['status'] ?? '';
			$l[]  = 'ok' === $core ? __( 'WordPress core files: compared with WordPress.org.', 'lumi-sentinelle-lite' ) : __( 'WordPress core files: WordPress.org did not answer, will retry tomorrow.', 'lumi-sentinelle-lite' );
			$pl   = $last['plugins'] ?? array();
			$l[]  = sprintf(
				/* translators: 1: checked count, 2: not on WordPress.org count, 3: errors count, 4: postponed count */
				__( 'Plugins: %1$d compared, %2$d not on WordPress.org (cannot be compared), %3$d without answer, %4$d postponed to the next check.', 'lumi-sentinelle-lite' ),
				count( (array) ( $pl['checked'] ?? array() ) ),
				count( (array) ( $pl['unchecked'] ?? array() ) ),
				count( (array) ( $pl['errors'] ?? array() ) ),
				count( (array) ( $pl['later'] ?? array() ) )
			);
			$vs   = $last['vuln']['status'] ?? '';
			$vmap = array(
				'ok'          => __( 'Known vulnerabilities: checked (Wordfence Intelligence).', 'lumi-sentinelle-lite' ),
				'no_key'      => __( 'Known vulnerabilities: not checked (no Wordfence key).', 'lumi-sentinelle-lite' ),
				'bad_key'     => __( 'Known vulnerabilities: Wordfence refused the key. Check it in your Wordfence account.', 'lumi-sentinelle-lite' ),
				'unavailable' => __( 'Known vulnerabilities: Wordfence did not answer, will retry tomorrow.', 'lumi-sentinelle-lite' ),
				'key_unreadable' => __( 'Known vulnerabilities: the saved key can no longer be read (the site security keys changed). Paste your Wordfence key again.', 'lumi-sentinelle-lite' ),
				'rate_limited'   => __( 'Known vulnerabilities: Wordfence refused because of too many downloads in a short time. Wait at least one hour; the daily check will retry.', 'lumi-sentinelle-lite' ),
			);
			if ( isset( $vmap[ $vs ] ) ) {
				$line = $vmap[ $vs ];
				if ( ! empty( $last['vuln']['detail'] ) ) {
					/* translators: %s: technical detail, e.g. HTTP 429 */
					$line .= ' ' . sprintf( __( '(Technical detail: %s)', 'lumi-sentinelle-lite' ), $last['vuln']['detail'] );
				}
				$l[] = $line;
			}
			if ( 'ok' === $vs && ! empty( $last['vuln']['reused'] ) && ! empty( $last['vuln']['at'] ) ) {
				/* translators: %s: time */
				$l[] = sprintf( __( 'Wordfence list downloaded at %s reused (a manual check downloads it at most once an hour).', 'lumi-sentinelle-lite' ), wp_date( get_option( 'time_format' ), (int) $last['vuln']['at'] ) );
			}
			if ( 'ok' === $vs && isset( $last['vuln']['records'] ) ) {
				$l[] = sprintf(
					/* translators: 1: records read, 2: records with a "cve" field, 3: records with a CVE id anywhere */
					__( 'Wordfence list: %1$d records read, %2$d with a CVE number field, %3$d with a CVE number anywhere (needed to spot exploited vulnerabilities).', 'lumi-sentinelle-lite' ),
					(int) $last['vuln']['records'],
					(int) ( $last['vuln']['cve_field'] ?? 0 ),
					(int) ( $last['vuln']['cve_any'] ?? 0 )
				);
			}
			$l[] = 'ok' === ( $last['kev'] ?? '' ) ? __( 'Exploited vulnerabilities list (CISA KEV): read.', 'lumi-sentinelle-lite' ) : __( 'Exploited vulnerabilities list (CISA KEV): unavailable, sorting without it.', 'lumi-sentinelle-lite' );
			return $l;
		}

		/**
		 * Source and license notices (HTML).
		 *
		 * @param array $rights Notices.
		 */
		private static function attribution_html( array $rights ) {
			echo '<div style="color:#666;font-size:12px;margin-top:8px">';
			if ( $rights ) {
				echo '<p>' . esc_html__( 'Vulnerability data: Wordfence Intelligence.', 'lumi-sentinelle-lite' ) . '</p>';
				foreach ( $rights as $r ) {
					echo '<details><summary>' . esc_html( $r[0] ) . '</summary><p>' . esc_html( $r[1] );
					if ( '' !== $r[2] ) {
						echo ' <a href="' . esc_url( $r[2] ) . '" target="_blank" rel="noopener noreferrer">' . esc_html( $r[2] ) . '</a>';
					}
					echo '</p></details>';
				}
			}
			echo '<p>' . esc_html__( 'Exploited vulnerabilities: CISA KEV catalog (CC0 1.0); no endorsement by CISA.', 'lumi-sentinelle-lite' ) . ' <a href="' . esc_url( self::URL_KEV_LIC ) . '" target="_blank" rel="noopener noreferrer">' . esc_html__( 'License', 'lumi-sentinelle-lite' ) . '</a></p>';
			echo '</div>';
		}

		/** Saves the settings form. */
		public static function save_settings() {
			if ( ! current_user_can( 'manage_options' ) ) {
				wp_die( esc_html__( 'Not allowed.', 'lumi-sentinelle-lite' ) );
			}
			check_admin_referer( 'lumi_sentinelle_lite_save' );
			$s            = self::settings();
			$msg          = 'saved';
			$old_key      = $s['wf_key'];
			$before       = $s['consent'];
			$s['consent'] = ! empty( $_POST['lsl_consent'] );
			$email        = isset( $_POST['lsl_email'] ) ? sanitize_email( wp_unslash( $_POST['lsl_email'] ) ) : '';
			$s['email']   = is_email( $email ) ? $email : '';
			$key          = isset( $_POST['lsl_key'] ) ? trim( sanitize_text_field( wp_unslash( $_POST['lsl_key'] ) ) ) : '';
			if ( ! empty( $_POST['lsl_key_delete'] ) ) {
				$s['wf_key'] = '';
				self::log( 'Wordfence key deleted.' );
			} elseif ( '' !== $key && preg_match( '/^[A-Za-z0-9._\-]{16,200}$/', $key ) ) {
				$s['wf_key'] = self::encrypt( $key );
				self::log( 'Wordfence key replaced.' );
			} elseif ( '' !== $key ) {
				$msg = 'badkey';
			}
			if ( $before !== $s['consent'] ) {
				$who = wp_get_current_user();
				self::log( ( $s['consent'] ? 'Online checks allowed by ' : 'Online checks turned off by ' ) . sanitize_user( $who->user_login ) . '.' );
			}
			if ( $s['wf_key'] !== $old_key ) {
				// New or deleted key: the next manual check downloads the list again.
				$state = self::state();
				unset( $state['last']['vuln'] );
				update_option( self::STATE, $state, false );
			}
			update_option( self::OPT, $s, false );
			wp_safe_redirect( self::page_url( $msg ) );
			exit;
		}

		/** "Run now" (no email). */
		public static function run_now() {
			if ( ! current_user_can( 'manage_options' ) ) {
				wp_die( esc_html__( 'Not allowed.', 'lumi-sentinelle-lite' ) );
			}
			check_admin_referer( 'lumi_sentinelle_lite_run' );
			$r = self::check( false );
			wp_safe_redirect( self::page_url( empty( $r['busy'] ) ? 'run' : 'busy' ) );
			exit;
		}

		/**
		 * Short log in its own option (60 lines). No personal data except admin logins.
		 *
		 * @param string $text Text.
		 */
		public static function log( $text ) {
			$log   = get_option( self::LOG, array() );
			$log   = is_array( $log ) ? $log : array();
			$log[] = array(
				't' => time(),
				'm' => (string) $text,
			);
			update_option( self::LOG, array_slice( $log, -self::MAX_LOG ), false );
		}
	}

	register_activation_hook( __FILE__, array( 'Lumi_Sentinelle_Lite', 'activate' ) );
	register_deactivation_hook( __FILE__, array( 'Lumi_Sentinelle_Lite', 'deactivate' ) );
	Lumi_Sentinelle_Lite::start();
}
