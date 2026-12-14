<?php
/**
 * Essais de Lumi Sentinelle Lite dans un VRAI WordPress (lancé par « wp eval-file »), réseau simulé (faux-reseau-lite.php).
 * Chaque ligne : « texte : OUI » ou « texte : NON (détail) ».
 */
$ok = 0;
$ko = 0;
function lsl_t( $texte, $cond, $detail = '' ) {
	global $ok, $ko;
	if ( $cond ) {
		++$ok;
		echo $texte . " : OUI\n";
	} else {
		++$ko;
		echo $texte . ' : NON ' . $detail . "\n";
	}
}
$req   = '/tmp/lsl-requetes.log';
$mails = '/tmp/lsl-mails.log';
@unlink( $req );
@unlink( $mails );
@unlink( '/tmp/lsl-sommes.json' );
@unlink( '/tmp/lsl-akismet.json' );
foreach ( array( '/tmp/lsl-wf-panne', '/tmp/lsl-wf-vide', '/tmp/lsl-wf-429', '/tmp/lsl-ua.log' ) as $f ) {
	@unlink( $f );
}
$C = 'Lumi_Sentinelle_Lite';

lsl_t( 'Extension chargée, version 0.1.6', class_exists( $C ) && '0.1.6' === $C::VERSION );
lsl_t( 'Contrôle du jour planifié (tâche WP-Cron)', (bool) wp_next_scheduled( $C::HOOK ) );
$t = wp_next_scheduled( $C::HOOK );
lsl_t( 'Planifié à 6 h 30, heure du site', '06:30' === wp_date( 'H:i', $t ), wp_date( 'H:i', $t ) );

// 1. Sans accord : aucune demande vers l'extérieur.
delete_option( $C::OPT );
delete_option( $C::STATE );
$C::check( true );
lsl_t( 'Sans la case « J\'accepte » : AUCUNE demande vers Internet', ! file_exists( $req ) || '' === trim( (string) file_get_contents( $req ) ), (string) @file_get_contents( $req ) );
$st = $C::state();
lsl_t( 'Sans accord : contrôle quand même fait (administrateurs, réglages)', isset( $st['last']['hardening'] ) && empty( $st['last']['online'] ) );
lsl_t( 'Sans accord : éditeur de fichiers signalé « À revoir »', isset( $st['problems']['hard:file_edit'] ) && 'info' === $st['problems']['hard:file_edit']['level'] );
lsl_t( 'Problème « À revoir » : AUCUN mail', ! file_exists( $mails ) );

// 2. Accord + clé.
update_option( $C::OPT, array( 'consent' => true, 'wf_key' => $C::encrypt( 'CLEDETEST0123456789abcdef' ), 'email' => '' ), false );
global $wpdb;
$brut = $wpdb->get_var( $wpdb->prepare( "SELECT option_value FROM {$wpdb->options} WHERE option_name = %s", $C::OPT ) );
lsl_t( 'Clé Wordfence enregistrée CHIFFRÉE (absente en clair de la base)', false === strpos( (string) $brut, 'CLEDETEST0123456789abcdef' ) );
lsl_t( 'Clé relue correctement', 'CLEDETEST0123456789abcdef' === $C::decrypt( $C::settings()['wf_key'] ) );
$C::check( true );
$st = $C::state();
$p  = $st['problems'];
$r  = (string) file_get_contents( $req );
lsl_t( 'Avec accord : demandes à WordPress.org et Wordfence, AUCUNE à CISA (KEV retiré en 0.1.4)', false !== strpos( $r, 'api.wordpress.org' ) && false !== strpos( $r, 'wordfence.com' ) && false === strpos( $r, 'cisa.gov' ) );
lsl_t( 'Clé envoyée SEULEMENT à Wordfence', 1 === preg_match_all( '/Bearer /', $r ) && 1 === preg_match( '/wordfence\.com[^\n]*Bearer CLEDETEST/', $r ) );
lsl_t( 'Aucune demande vers un autre site (ni vers l\'auteur)', 0 === preg_match( '#^(?!https://(api\.wordpress\.org|downloads\.wordpress\.org|www\.wordfence\.com)/)#m', trim( $r ) ), $r );
$k = 'vuln:plugin:akismet:wf-1';
lsl_t( 'Faille d\'Akismet trouvée', isset( $p[ $k ] ) );
lsl_t( 'Faille d\'une extension : « Important » si elle est active, sinon « À vérifier »', isset( $p[ $k ] ) && ( is_plugin_active( 'akismet/akismet.php' ) ? 'important' : 'info' ) === $p[ $k ]['level'], isset( $p[ $k ] ) ? $p[ $k ]['level'] : '' );
lsl_t( 'Lien vers la fiche Wordfence gardé', isset( $p[ $k ] ) && 0 === strpos( $p[ $k ]['link'], 'https://www.wordfence.com/threat-intel/' ) );
lsl_t( 'Mention Defiant + texte de licence gardés', isset( $p[ $k ] ) && 'Copyright 2012-2026 Defiant Inc.' === $p[ $k ]['rights'][1][0] && false !== strpos( $p[ $k ]['rights'][1][1], 'TEST' ) && false !== strpos( $p[ $k ]['rights'][0][0], 'subject to copyright' ) );
lsl_t( 'Extension absente du site : pas signalée', ! isset( $p['vuln:plugin:pas-installee:wf-2'] ) );
lsl_t( 'Version non touchée (1.0-1.1) : pas signalée', ! isset( $p['vuln:plugin:akismet:wf-3'] ) );
lsl_t( 'Thème désactivé avec faille : « À revoir »', isset( $p['vuln:theme:twentytwentyfour:wf-4'] ) && 'info' === $p['vuln:theme:twentytwentyfour:wf-4']['level'] );
lsl_t( 'Fichiers du cœur intacts : aucun problème « core »', ! array_filter( array_keys( $p ), fn( $x ) => 0 === strpos( $x, 'core:' ) ) );
lsl_t( 'Akismet comparé avec ses sommes officielles', in_array( 'akismet', (array) $st['last']['plugins']['checked'], true ) );
lsl_t( 'Hello Dolly (fichier seul) : « impossible à comparer »', in_array( 'hello', (array) $st['last']['plugins']['unchecked'], true ) );
lsl_t( 'Nombre de fiches lues gardé (4)', 4 === $st['last']['vuln']['records'] );
lsl_t( 'Nombre de fiches affiché sur la page', (bool) array_filter( $C::status_lines( $st['last'] ), fn( $x ) => false !== strpos( $x, '4 records read' ) ) );
lsl_t( 'Fichier temporaire de la liste effacé', ! glob( get_temp_dir() . '*lumi-sentinelle-lite-feed*' ) );

// 3. Attaques simulées.
activate_plugin( 'akismet/akismet.php' );
@unlink( $mails );
$cible = ABSPATH . 'wp-includes/version.php';
$orig  = file_get_contents( $cible );
file_put_contents( $cible, $orig . "\n// modifié par le test\n" );
file_put_contents( ABSPATH . 'wp-includes/porte-derobee-test.php', '<?php // test' );
file_put_contents( WP_PLUGIN_DIR . '/akismet/porte-test.php', '<?php // test' );
$uid = wp_insert_user( array( 'user_login' => 'pirate_test', 'user_pass' => wp_generate_password(), 'role' => 'administrator', 'user_email' => 'pirate@example.com' ) );
$C::check( true );
$p = $C::state()['problems'];
lsl_t( 'Fichier du cœur modifié : Urgent', isset( $p['core:modified:wp-includes/version.php'] ) && 'urgent' === $p['core:modified:wp-includes/version.php']['level'] );
lsl_t( 'Fichier PHP inconnu dans wp-includes : Urgent', isset( $p['core:unknown:wp-includes/porte-derobee-test.php'] ) );
lsl_t( 'Fichier PHP en trop dans Akismet : Urgent', isset( $p['plugin:extra:akismet/porte-test.php'] ) );
lsl_t( 'Nouvel administrateur : Urgent', isset( $p[ 'admin:' . $uid ] ) && 'urgent' === $p[ 'admin:' . $uid ]['level'] );
lsl_t( 'Extension active avec faille : Important', isset( $p['vuln:plugin:akismet:wf-1'] ) && 'important' === $p['vuln:plugin:akismet:wf-1']['level'] );
$m = (string) @file_get_contents( $mails );
lsl_t( '1 seul mail envoyé, à l\'adresse d\'administration', 1 === substr_count( $m, '=== ' ) && false !== strpos( $m, '=== ' . get_option( 'admin_email' ) . ' |' ) );
lsl_t( 'Objet du mail : [URGENT]', false !== strpos( $m, '[URGENT]' ) );
lsl_t( 'Mail : fichier modifié, nouvel admin, faille, lien de la fiche', false !== strpos( $m, 'wp-includes/version.php' ) && false !== strpos( $m, 'pirate_test' ) && false !== strpos( $m, 'threat-intel' ) );
lsl_t( 'Mail : mentions Wordfence (Defiant + licence), plus aucune mention CISA', false !== strpos( $m, 'Defiant Inc.' ) && false !== strpos( $m, 'TEST' ) && false === strpos( $m, 'CISA' ) );
lsl_t( 'Mail : texte de la faille en texte brut (balise <script> jamais interprétée, mail non HTML)', false === stripos( $m, 'Content-Type: text/html' ) );
@unlink( $mails );
$C::check( true );
lsl_t( 'Mêmes problèmes le lendemain : AUCUN nouveau mail', ! file_exists( $mails ) );

// 4. Page d'administration (rendu, échappement).
wp_set_current_user( 1 );
ob_start();
$C::page();
$h = ob_get_clean();
lsl_t( 'Page : titre de la faille échappé (pas de <script> brut)', false === strpos( $h, '<script>x</script>' ) && false !== strpos( $h, '&lt;script&gt;' ) );
lsl_t( 'Page : champ de la clé protégé contre le remplissage automatique du mot de passe', false !== strpos( $h, 'name="lsl_key" class="regular-text" autocomplete="new-password"' ) );
lsl_t( 'Page : clé jamais affichée', false === strpos( $h, 'CLEDETEST' ) );
lsl_t( 'Page : un seul lien d\'aide vers l\'auteur', 1 === substr_count( $h, 'justinlorthiois.fr' ) );
lsl_t( 'Page : bouton « Je connais ces nouveaux administrateurs »', false !== strpos( $h, 'lumi_sentinelle_lite_admins_ok' ) );
wp_set_current_user( 0 );
ob_start();
$C::page();
lsl_t( 'Page vide pour un visiteur non connecté', '' === ob_get_clean() );

// 5. Retour à l'état propre.
file_put_contents( $cible, $orig );
unlink( ABSPATH . 'wp-includes/porte-derobee-test.php' );
unlink( WP_PLUGIN_DIR . '/akismet/porte-test.php' );
require_once ABSPATH . 'wp-admin/includes/user.php';
wp_delete_user( $uid );
$C::check( true );
$p = $C::state()['problems'];
lsl_t( 'Problèmes réglés : ils disparaissent de la liste', ! isset( $p['core:modified:wp-includes/version.php'] ) && ! isset( $p[ 'admin:' . $uid ] ) && ! isset( $p['plugin:extra:akismet/porte-test.php'] ) );
lsl_t( 'Alertes réglées oubliées (un retour sera de nouveau envoyé)', ! isset( $C::state()['sent']['core:modified:wp-includes/version.php'] ) );

// 6. Mauvaise clé.
update_option( $C::OPT, array_merge( $C::settings(), array( 'wf_key' => $C::encrypt( 'MAUVAISECLE0123456789' ) ) ), false );
$st0 = $C::state();
unset( $st0['last']['vuln'] ); // comme le formulaire quand la clé change
update_option( $C::STATE, $st0, false );
$C::check( false );
lsl_t( 'Clé refusée par Wordfence : message clair « clé refusée »', 'bad_key' === $C::state()['last']['vuln']['status'] );

// 7. Plus de 60 lignes de journal : coupé.
for ( $i = 0; $i < 70; $i++ ) {
	$C::log( 'ligne ' . $i );
}
lsl_t( 'Journal limité à 60 lignes', 60 === count( get_option( $C::LOG ) ) );

// 8. Verrou : un seul contrôle à la fois.
add_option( $C::LOCK, time(), '', false );
$r = $C::check( false );
lsl_t( 'Deux contrôles en même temps : le 2e attend', ! empty( $r['busy'] ) );
delete_option( $C::LOCK );

// 9. Demandes de la pré-relecture wordpress.org (06/12) : pas de fichiers de langue, pas de load_plugin_textdomain, set_time_limit seulement autour du téléchargement Wordfence.
$src = file_get_contents( WP_PLUGIN_DIR . '/lumi-sentinelle-lite/lumi-sentinelle-lite.php' );
lsl_t( 'Aucun dossier languages dans le paquet', ! file_exists( WP_PLUGIN_DIR . '/lumi-sentinelle-lite/languages' ) );
lsl_t( 'Plus de load_plugin_textdomain ni Domain Path', false === strpos( $src, 'load_plugin_textdomain' ) && false === strpos( $src, 'Domain Path' ) );
$fn = substr( $src, strpos( $src, 'public static function check_vulns' ) );
$fn = substr( $fn, 0, strpos( $fn, 'wp_remote_get' ) );
lsl_t( 'set_time_limit seulement autour du téléchargement Wordfence, après le test de la clé', 2 === substr_count( $src, '@set_time_limit(' ) && false !== strpos( $fn, '@set_time_limit(' ) && strpos( $fn, 'no_key' ) < strpos( $fn, '@set_time_limit(' ) );
// 9b. Relecture wordpress.org du 14/12 : la limite de l'hébergeur est TOUJOURS remise après le téléchargement (finally), quel que soit le résultat.
$cv = substr( $src, strpos( $src, 'public static function check_vulns' ) );
$cv = substr( $cv, 0, strpos( $cv, 'private static function fetch_vulns' ) );
lsl_t( 'Limite de l\'hébergeur remise après le téléchargement (try/finally)', false !== strpos( $cv, 'finally' ) && false !== strpos( $cv, '@set_time_limit( $host_limit )' ) && strpos( $cv, 'finally' ) < strpos( $cv, '@set_time_limit( $host_limit )' ) && false === strpos( $cv, 'wp_remote_get' ) );
$lim0 = (int) ini_get( 'max_execution_time' );
update_option( $C::OPT, array_merge( $C::settings(), array( 'wf_key' => $C::encrypt( 'CLEDETEST0123456789abcdef' ) ) ), false );
set_time_limit( 30 );
$C::check_vulns( $C::inventory(), 'CLEDETEST0123456789abcdef' );
lsl_t( 'Après le contrôle des failles, max_execution_time revient à la valeur d\'avant (30)', 30 === (int) ini_get( 'max_execution_time' ) );
set_time_limit( $lim0 );

// 10. Relecture du 05/12 : cas ajoutés.
update_option( $C::OPT, array_merge( $C::settings(), array( 'wf_key' => $C::encrypt( 'CLEDETEST0123456789abcdef' ) ) ), false );
delete_option( $C::STATE );
deactivate_plugins( 'akismet/akismet.php' );
@unlink( $mails );
$C::check( true );
$p = $C::state()['problems'];
lsl_t( 'Extension désactivée avec faille : « À vérifier », AUCUN mail', isset( $p['vuln:plugin:akismet:wf-1'] ) && 'info' === $p['vuln:plugin:akismet:wf-1']['level'] && false === strpos( (string) @file_get_contents( $mails ), 'Akismet' ) );
activate_plugin( 'akismet/akismet.php' );
@unlink( $mails );
$C::check( true );
$m = (string) @file_get_contents( $mails );
lsl_t( 'La même extension est réactivée : la faille devient « Important », NOUVEAU mail', false !== strpos( $m, 'Akismet' ) );
@unlink( $mails );
touch( '/tmp/lsl-wf-panne' );
$C::check( true );
$st = $C::state();
lsl_t( 'Wordfence en panne un jour : la faille reste listée (pas de faux « réglé »)', isset( $st['problems']['vuln:plugin:akismet:wf-1'] ) && 'unavailable' === $st['last']['vuln']['status'] );
unlink( '/tmp/lsl-wf-panne' );
$C::check( true );
lsl_t( 'Wordfence revenu le lendemain : AUCUN mail répété', ! file_exists( $mails ) );
touch( '/tmp/lsl-wf-vide' );
$C::check( true );
lsl_t( 'Liste Wordfence vide ou coupée : « indisponible », jamais « vérifiée »', 'unavailable' === $C::state()['last']['vuln']['status'] );
unlink( '/tmp/lsl-wf-vide' );
$ua = (string) @file_get_contents( '/tmp/lsl-ua.log' );
lsl_t( 'Wordfence ne reçoit PAS l\'adresse du site (user agent de l\'extension)', '' !== $ua && false === strpos( $ua, 'localhost' ) && false !== strpos( $ua, 'Lumi-Sentinelle-Lite' ) );
update_option( $C::OPT, array_merge( $C::settings(), array( 'wf_key' => 's1:' . base64_encode( str_repeat( 'x', 60 ) ) ) ), false );
$C::check( false );
lsl_t( 'Clé illisible (clés du site changées) : message « collez de nouveau la clé »', 'key_unreadable' === $C::state()['last']['vuln']['status'] );
lsl_t( 'Versions : 5.0 = 5.0.0 (borne exclue respectée)', ! $C::version_affected( '5.0', array( array( 'from_version' => '*', 'from_inclusive' => true, 'to_version' => '5.0.0', 'to_inclusive' => false ) ) ) && $C::version_affected( '4.9.9', array( array( 'from_version' => '*', 'from_inclusive' => true, 'to_version' => '5.0.0', 'to_inclusive' => false ) ) ) );
update_option( $C::OPT, array_merge( $C::settings(), array( 'consent' => false ) ), false );
$C::check( false );
lsl_t( 'Accord retiré : les problèmes « en ligne » disparaissent', ! array_filter( array_keys( $C::state()['problems'] ), fn( $x ) => 0 === strpos( $x, 'vuln:' ) || 0 === strpos( $x, 'core:' ) ) );

// 11. Essai sur le site de test, 0.1.2, 05/12 (« Wordfence n'a pas répondu ») : vraie raison affichée, pas de téléchargements répétés.
update_option( $C::OPT, array( 'consent' => true, 'wf_key' => $C::encrypt( 'CLEDETEST0123456789abcdef' ), 'email' => '' ), false );
delete_option( $C::STATE );
touch( '/tmp/lsl-wf-429' );
$C::check( true );
$st = $C::state();
lsl_t( 'Wordfence répond 429 : état « trop de téléchargements »', 'rate_limited' === $st['last']['vuln']['status'], $st['last']['vuln']['status'] );
lsl_t( 'Détail technique gardé : HTTP 429 + Retry-After', 'HTTP 429, Retry-After: 3600' === ( $st['last']['vuln']['detail'] ?? '' ), $st['last']['vuln']['detail'] ?? '' );
lsl_t( 'Page : le détail technique est affiché', (bool) array_filter( $C::status_lines( $st['last'] ), fn( $x ) => false !== strpos( $x, 'HTTP 429' ) ) );
unlink( '/tmp/lsl-wf-429' );
$C::check( true );
@unlink( $req );
$C::check( false );
$st = $C::state();
lsl_t( 'Contrôle manuel moins d\'1 h après : liste réutilisée, AUCUN nouveau téléchargement Wordfence', ! empty( $st['last']['vuln']['reused'] ) && false === strpos( (string) @file_get_contents( $req ), 'wordfence.com' ) );
lsl_t( 'Liste réutilisée : failles toujours listées', isset( $st['problems']['vuln:plugin:akismet:wf-1'] ) );
lsl_t( 'Page : « liste … réutilisée » affiché', (bool) array_filter( $C::status_lines( $st['last'] ), fn( $x ) => false !== strpos( $x, 'reused' ) ) );
@unlink( $req );
$C::check( true );
lsl_t( 'Contrôle du jour (6 h 30) : liste téléchargée de nouveau', false !== strpos( (string) @file_get_contents( $req ), 'wordfence.com' ) );
$_POST = array( '_wpnonce' => wp_create_nonce( 'lumi_sentinelle_lite_save' ), 'lsl_consent' => '1', 'lsl_key' => 'NOUVELLECLE0123456789', 'lsl_email' => '' );
$_REQUEST = $_POST;
wp_set_current_user( 1 );
add_filter( 'wp_redirect', function () { throw new Exception( 'redirect' ); } );
try {
	$C::save_settings();
} catch ( Exception $e ) {
	unset( $e );
}
lsl_t( 'Nouvelle clé enregistrée : la liste n\'est plus réutilisée (nouveau téléchargement au prochain clic)', ! isset( $C::state()['last']['vuln'] ) );
wp_set_current_user( 0 );

echo "TOTAL $ok/" . ( $ok + $ko ) . "\n";
