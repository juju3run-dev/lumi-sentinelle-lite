<?php
/**
 * Mu-plugin de TEST uniquement (jamais livré) : coupe Internet et simule WordPress.org, Wordfence et CISA.
 * Note chaque demande dans /tmp/lsl-requetes.log et chaque mail dans /tmp/lsl-mails.log.
 */
add_filter( 'pre_http_request', function ( $pre, $args, $url ) {
	file_put_contents( '/tmp/lsl-requetes.log', $url . ' | ' . ( $args['headers']['Authorization'] ?? '' ) . "\n", FILE_APPEND );
	$ok = function ( $body ) { return array( 'response' => array( 'code' => 200, 'message' => 'OK' ), 'body' => $body, 'headers' => array(), 'cookies' => array() ); };
	if ( false !== strpos( $url, 'api.wordpress.org/core/checksums' ) ) {
		if ( ! is_file( '/tmp/lsl-sommes.json' ) ) {
			$s  = array();
			$it = new RecursiveIteratorIterator( new RecursiveDirectoryIterator( ABSPATH, FilesystemIterator::SKIP_DOTS ) );
			foreach ( $it as $f ) {
				$rel = str_replace( ABSPATH, '', $f->getPathname() );
				if ( ( preg_match( '#^(wp-admin|wp-includes)/#', $rel ) || preg_match( '#^[^/]+\.php$#', $rel ) ) && 'wp-config.php' !== $rel ) {
					$s[ $rel ] = md5_file( $f->getPathname() );
				}
			}
			file_put_contents( '/tmp/lsl-sommes.json', wp_json_encode( array( 'checksums' => $s ) ) );
		}
		return $ok( file_get_contents( '/tmp/lsl-sommes.json' ) );
	}
	if ( preg_match( '#downloads\.wordpress\.org/plugin-checksums/([^/]+)/#', $url, $m ) ) {
		$dir = WP_PLUGIN_DIR . '/' . rawurldecode( $m[1] );
		if ( 'akismet' !== rawurldecode( $m[1] ) || ! is_dir( $dir ) ) {
			return array( 'response' => array( 'code' => 404, 'message' => 'Not Found' ), 'body' => '', 'headers' => array(), 'cookies' => array() );
		}
		if ( ! is_file( '/tmp/lsl-akismet.json' ) ) {
			$files = array();
			$it    = new RecursiveIteratorIterator( new RecursiveDirectoryIterator( $dir, FilesystemIterator::SKIP_DOTS ) );
			foreach ( $it as $f ) {
				$files[ substr( $f->getPathname(), strlen( $dir ) + 1 ) ] = array( 'sha256' => hash_file( 'sha256', $f->getPathname() ) );
			}
			file_put_contents( '/tmp/lsl-akismet.json', wp_json_encode( array( 'files' => $files ) ) );
		}
		return $ok( file_get_contents( '/tmp/lsl-akismet.json' ) );
	}
	if ( false !== strpos( $url, 'cisa.gov' ) ) {
		if ( is_file( '/tmp/lsl-kev-panne' ) ) {
			return new WP_Error( 'http_request_failed', 'panne simulée' );
		}
		return $ok( wp_json_encode( array( 'vulnerabilities' => array( array( 'cveID' => 'CVE-2099-0001' ), array( 'cveID' => 'CVE-2099-9999' ) ) ) ) );
	}
	if ( false !== strpos( $url, 'wordfence.com/api/intelligence/v3' ) ) {
		$auth = $args['headers']['Authorization'] ?? '';
		file_put_contents( '/tmp/lsl-ua.log', ( $args['user-agent'] ?? '' ) . "\n", FILE_APPEND );
		if ( is_file( '/tmp/lsl-wf-panne' ) ) {
			return array( 'response' => array( 'code' => 503, 'message' => 'Down' ), 'body' => '', 'headers' => array(), 'cookies' => array() );
		}
		if ( is_file( '/tmp/lsl-wf-429' ) ) {
			return array( 'response' => array( 'code' => 429, 'message' => 'Too Many Requests' ), 'body' => '', 'headers' => array( 'retry-after' => '3600' ), 'cookies' => array() );
		}
		if ( is_file( '/tmp/lsl-wf-vide' ) ) {
			file_put_contents( $args['filename'], '{"error":"maintenance"}' );
			return array( 'response' => array( 'code' => 200, 'message' => 'OK' ), 'body' => '', 'headers' => array(), 'cookies' => array(), 'filename' => $args['filename'] );
		}
		if ( 'Bearer MAUVAISECLE0123456789' === $auth ) {
			return array( 'response' => array( 'code' => 401, 'message' => 'Unauthorized' ), 'body' => '', 'headers' => array(), 'cookies' => array() );
		}
		$tout = array( 'from_version' => '*', 'from_inclusive' => true, 'to_version' => '*', 'to_inclusive' => true );
		$droits = array( 'message' => 'This record contains material that is subject to copyright', 'defiant' => array( 'notice' => 'Copyright 2012-2026 Defiant Inc.', 'license' => 'Defiant hereby grants you a perpetual ... license (TEST).', 'license_url' => 'https://www.wordfence.com/wordfence-intelligence-terms-and-conditions/' ) );
		$flux = array(
			'wf-1' => array( 'id' => 'wf-1', 'title' => 'Fausse faille exploitée "test" <script>x</script>', 'software' => array( array( 'type' => 'plugin', 'name' => 'Akismet', 'slug' => 'akismet', 'affected_versions' => array( '*' => $tout ), 'patched' => true, 'patched_versions' => array( '99.0' ) ) ), 'informational' => false, 'references' => array( 'https://www.wordfence.com/threat-intel/vulnerabilities/id/wf-1', 'https://www.cve.org/CVERecord?id=CVE-2099-0001' ), 'published' => '2026-01-01 00:00:00', 'copyrights' => $droits ),
			'wf-2' => array( 'id' => 'wf-2', 'title' => 'Faille extension absente', 'software' => array( array( 'type' => 'plugin', 'name' => 'X', 'slug' => 'pas-installee', 'affected_versions' => array( '*' => $tout ), 'patched' => false, 'patched_versions' => array() ) ), 'informational' => false, 'references' => array(), 'copyrights' => $droits ),
			'wf-3' => array( 'id' => 'wf-3', 'title' => 'Faille ancienne version', 'software' => array( array( 'type' => 'plugin', 'name' => 'Akismet', 'slug' => 'akismet', 'affected_versions' => array( '1.0 - 1.1' => array( 'from_version' => '1.0', 'from_inclusive' => true, 'to_version' => '1.1', 'to_inclusive' => true ) ), 'patched' => true, 'patched_versions' => array( '1.2' ) ) ), 'informational' => false, 'references' => array(), 'copyrights' => $droits ),
			'wf-4' => array( 'id' => 'wf-4', 'title' => 'Faille du theme desactive', 'software' => array( array( 'type' => 'theme', 'name' => 'T', 'slug' => 'twentytwentyfour', 'affected_versions' => array( '*' => $tout ), 'patched' => false, 'patched_versions' => array() ) ), 'informational' => false, 'references' => array(), 'copyrights' => $droits ),
		);
		file_put_contents( $args['filename'], wp_json_encode( $flux ) );
		return array( 'response' => array( 'code' => 200, 'message' => 'OK' ), 'body' => '', 'headers' => array(), 'cookies' => array(), 'filename' => $args['filename'] );
	}
	return new WP_Error( 'http_request_failed', 'Internet coupé pour le test' );
}, 10, 3 );
add_filter( 'pre_wp_mail', function ( $r, $atts ) {
	file_put_contents( '/tmp/lsl-mails.log', '=== ' . ( is_array( $atts['to'] ) ? implode( ',', $atts['to'] ) : $atts['to'] ) . ' | ' . $atts['subject'] . "\n" . $atts['message'] . "\n", FILE_APPEND );
	return true;
}, 10, 2 );
