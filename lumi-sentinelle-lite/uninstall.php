<?php
/**
 * Uninstall: removes every option of Lumi Sentinelle Lite and its schedule.
 *
 * @package Lumi_Sentinelle_Lite
 */

if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
	exit;
}

foreach ( array( 'lumi_sentinelle_lite_settings', 'lumi_sentinelle_lite_state', 'lumi_sentinelle_lite_lock', 'lumi_sentinelle_lite_log' ) as $lumi_sentinelle_lite_option ) {
	delete_option( $lumi_sentinelle_lite_option );
}
wp_clear_scheduled_hook( 'lumi_sentinelle_lite_daily' );
foreach ( (array) glob( trailingslashit( get_temp_dir() ) . '*lumi-sentinelle-lite-feed*' ) as $lumi_sentinelle_lite_file ) {
	wp_delete_file( $lumi_sentinelle_lite_file );
}
