<?php
/**
 * Clean uninstaller for PulseInspector.
 * Removes all plugin tables, options, transients, cron events, lock directory, and the # BEGIN PulseInspector .htaccess block.
 *
 * @package PulseInspector
 */

defined( 'ABSPATH' ) || exit;
defined( 'WP_UNINSTALL_PLUGIN' ) || exit;

/**
 * Resolves the WordPress home directory via get_home_path() with ABSPATH only as a final fallback.
 *
 * @return string|null Validated directory path without trailing slash, or null on failure.
 */
function pulseinspector_uninstall_get_home_dir(): ?string {
	if ( ! function_exists( 'get_home_path' ) ) {
		$file_php = ABSPATH . 'wp-admin/includes/file.php';
		if ( is_file( $file_php ) ) {
			require_once $file_php;
		}
	}

	$home_path = function_exists( 'get_home_path' ) ? get_home_path() : '';
	if ( ! is_string( $home_path ) || '' === trim( $home_path ) ) {
		$home_path = ABSPATH;
	}

	$real_home = realpath( $home_path );
	if ( false === $real_home || ! is_dir( $real_home ) ) {
		return null;
	}

	return rtrim( $real_home, '/\\' );
}

/**
 * Removes the # BEGIN PulseInspector ... # END PulseInspector block from the root .htaccess safely.
 *
 * @return void
 */
function pulseinspector_uninstall_clean_htaccess(): void {
	$real_home = pulseinspector_uninstall_get_home_dir();
	if ( null === $real_home ) {
		return;
	}

	$base_dir = $real_home . DIRECTORY_SEPARATOR;
	$target   = $base_dir . '.htaccess';

	if ( is_link( $target ) || ! is_file( $target ) ) {
		return;
	}

	$real_target = realpath( $target );
	if (
		false === $real_target ||
		0 !== strpos( $real_target, $base_dir ) ||
		dirname( $real_target ) !== $real_home ||
		'.htaccess' !== basename( $real_target )
	) {
		return;
	}

	// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_is_writable -- Pre-flight writability check before flock().
	if ( ! is_readable( $real_target ) || ! is_writable( $real_target ) ) {
		return;
	}

	// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Exclusive flock() requires a native stream handle.
	$handle = fopen( $real_target, 'c+b' );
	if ( false === $handle ) {
		return;
	}

	if ( ! flock( $handle, LOCK_EX ) ) {
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Closing lock handle on failure.
		fclose( $handle );
		return;
	}

	rewind( $handle );
	$original = stream_get_contents( $handle );

	if ( is_string( $original ) && false !== strpos( $original, '# BEGIN PulseInspector' ) ) {
		$cleaned = preg_replace(
			'/^[ \t]*# BEGIN PulseInspector\b.*?^[ \t]*# END PulseInspector[ \t]*\r?\n?/ms',
			'',
			$original
		);

		if ( is_string( $cleaned ) && $cleaned !== $original ) {
			$cleaned = ltrim( $cleaned, "\r\n" );
			rewind( $handle );
			ftruncate( $handle, 0 );

			$length  = strlen( $cleaned );
			$written = 0;

			while ( $written < $length ) {
				// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite -- Writing under active LOCK_EX.
				$bytes = fwrite( $handle, substr( $cleaned, $written ) );
				if ( false === $bytes || 0 === $bytes ) {
					// Restore original content on short write.
					rewind( $handle );
					ftruncate( $handle, 0 );
					// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite -- Rollback write under LOCK_EX.
					fwrite( $handle, $original );
					break;
				}
				$written += $bytes;
			}

			fflush( $handle );
		}
	}

	flock( $handle, LOCK_UN );
	// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Closing locked stream handle.
	fclose( $handle );
	clearstatcache( true, $real_target );
}

/**
 * Removes the protected uploads/pulseinspector/ lock directory and its contents cleanly via WP_Filesystem.
 *
 * @return void
 */
function pulseinspector_uninstall_clean_lock_dir(): void {
	$upload_dir = wp_upload_dir();
	if ( ! is_array( $upload_dir ) || ! empty( $upload_dir['error'] ) || empty( $upload_dir['basedir'] ) ) {
		return;
	}

	$real_uploads = realpath( (string) $upload_dir['basedir'] );
	if ( false === $real_uploads ) {
		return;
	}

	$lock_dir = rtrim( $real_uploads, '/\\' ) . DIRECTORY_SEPARATOR . 'pulseinspector';
	if ( is_link( $lock_dir ) || ! is_dir( $lock_dir ) ) {
		return;
	}

	$real_lock_dir = realpath( $lock_dir );
	if ( false === $real_lock_dir || dirname( $real_lock_dir ) !== rtrim( $real_uploads, '/\\' ) ) {
		return;
	}

	if ( ! function_exists( 'WP_Filesystem' ) ) {
		$file_php = ABSPATH . 'wp-admin/includes/file.php';
		if ( is_file( $file_php ) ) {
			require_once $file_php;
		}
	}

	global $wp_filesystem;
	if ( function_exists( 'WP_Filesystem' ) && WP_Filesystem() && is_object( $wp_filesystem ) ) {
		$wp_filesystem->delete( $real_lock_dir, true );
	}
}

/**
 * Cleans up all PulseInspector database tables, options, transients, lock files, and cron hooks for the current blog.
 *
 * @return void
 */
function pulseinspector_uninstall_site_data(): void {
	global $wpdb;

	// 1. Unschedule cron events.
	wp_clear_scheduled_hook( 'pulseinspector_prune_events' );
	wp_clear_scheduled_hook( 'pulseinspector_rollback_timeout' );
	wp_clear_scheduled_hook( 'pulseinspector_radar_hourly_audit' );
	wp_clear_scheduled_hook( 'pulseinspector_prune_metrics' );
	wp_clear_scheduled_hook( 'pulseinspector_integrity_daily_scan' );

	// 2. Drop all allowlisted pulseinspector_* tables.
	$table_suffixes = array(
		'metrics_hourly',
		'events',
		'file_hashes',
	);

	foreach ( $table_suffixes as $suffix ) {
		$table_name = $wpdb->prefix . 'pulseinspector_' . $suffix;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.DirectDatabaseQuery.SchemaChange -- Clean removal of allowlisted custom plugin table on uninstall.
		$wpdb->query( $wpdb->prepare( 'DROP TABLE IF EXISTS %i', $table_name ) );
	}

	// 3. Delete all plugin options.
	$options = array(
		'pulseinspector_settings',
		'pulseinspector_db_version',
		'pulseinspector_rollback_state',
		'pulseinspector_last_snapshot',
	);

	foreach ( $options as $option_name ) {
		delete_option( $option_name );
	}

	// 4. Delete any PulseInspector transients.
	// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Removing plugin transients on uninstall.
	$wpdb->query(
		$wpdb->prepare(
			'DELETE FROM %i WHERE option_name LIKE %s OR option_name LIKE %s',
			$wpdb->options,
			$wpdb->esc_like( '_transient_pulseinspector_' ) . '%',
			$wpdb->esc_like( '_transient_timeout_pulseinspector_' ) . '%'
		)
	);

	// 5. Remove the protected uploads/pulseinspector/ lock directory.
	pulseinspector_uninstall_clean_lock_dir();
}

// Always remove the PulseInspector block from root .htaccess once.
pulseinspector_uninstall_clean_htaccess();

if ( is_multisite() ) {
	$pulseinspector_site_ids = get_sites(
		array(
			'fields' => 'ids',
			'number' => 0,
		)
	);

	foreach ( $pulseinspector_site_ids as $pulseinspector_site_id ) {
		switch_to_blog( (int) $pulseinspector_site_id );
		pulseinspector_uninstall_site_data();
		restore_current_blog();
	}
} else {
	pulseinspector_uninstall_site_data();
}
