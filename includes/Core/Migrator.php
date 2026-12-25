<?php
/**
 * Database schema manager and versioned migrator.
 *
 * @package PulseInspector\Core
 */

namespace PulseInspector\Core;

defined( 'ABSPATH' ) || exit;

/**
 * Class Migrator
 */
final class Migrator {

	/**
	 * Option name storing the installed database schema version.
	 *
	 * @var string
	 */
	public const OPTION_DB_VERSION = 'pulseinspector_db_version';

	/**
	 * Allowlisted plugin table suffixes.
	 *
	 * @var array<int, string>
	 */
	private const ALLOWED_TABLES = array(
		'metrics_hourly',
		'events',
		'file_hashes',
	);

	/**
	 * Returns a fully prefixed table name for an allowlisted suffix.
	 *
	 * @param string $suffix Table suffix without prefix (metrics_hourly, events, file_hashes).
	 * @return string
	 *
	 * @throws \InvalidArgumentException When the table suffix is not allowlisted.
	 */
	public static function get_table_name( string $suffix ): string {
		global $wpdb;

		if ( ! in_array( $suffix, self::ALLOWED_TABLES, true ) ) {
			throw new \InvalidArgumentException( 'Invalid PulseInspector table suffix.' );
		}

		return $wpdb->prefix . 'pulseinspector_' . $suffix;
	}

	/**
	 * Returns all prefixed PulseInspector table names keyed by suffix.
	 *
	 * @return array<string, string>
	 */
	public static function get_all_tables(): array {
		$tables = array();

		foreach ( self::ALLOWED_TABLES as $suffix ) {
			$tables[ $suffix ] = self::get_table_name( $suffix );
		}

		return $tables;
	}

	/**
	 * Runs database migration if the stored schema version differs from the current plugin DB version.
	 *
	 * @return void
	 */
	public static function maybe_upgrade(): void {
		$installed_version = get_option( self::OPTION_DB_VERSION, '' );

		if ( ! is_string( $installed_version ) || PULSEINSPECTOR_DB_VERSION !== $installed_version ) {
			self::migrate();
		}
	}

	/**
	 * Creates or updates all versioned PulseInspector database tables using dbDelta.
	 * Compatible with MySQL 5.7+, MariaDB 10.3+, and MySQL 8.4 strict mode.
	 *
	 * @return void
	 */
	public static function migrate(): void {
		if ( ! function_exists( 'dbDelta' ) ) {
			require_once ABSPATH . 'wp-admin/includes/upgrade.php';
		}

		// Upgrade Sprint 1 placeholder metrics_hourly schema to Sprint 3 wide hourly bucket schema cleanly.
		self::maybe_upgrade_metrics_hourly_schema();

		foreach ( self::ALLOWED_TABLES as $suffix ) {
			self::migrate_table( $suffix );
		}

		update_option( self::OPTION_DB_VERSION, PULSEINSPECTOR_DB_VERSION, true );
	}

	/**
	 * Replaces the empty Sprint 1 metrics_hourly placeholder schema with the Sprint 3 wide hourly bucket schema.
	 *
	 * @return void
	 */
	private static function maybe_upgrade_metrics_hourly_schema(): void {
		global $wpdb;

		if ( ! self::table_exists( 'metrics_hourly' ) ) {
			return;
		}

		$table_name = self::get_table_name( 'metrics_hourly' );

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Checking schema version column during one-time migration.
		$has_hour_bucket = $wpdb->get_var(
			$wpdb->prepare(
				'SELECT COLUMN_NAME FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = %s AND COLUMN_NAME = %s LIMIT 1',
				$table_name,
				'hour_bucket'
			)
		);

		if ( 'hour_bucket' !== $has_hour_bucket ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.DirectDatabaseQuery.SchemaChange -- One-time upgrade from Sprint 1 placeholder schema to Sprint 3 hourly bucket schema.
			$wpdb->query( $wpdb->prepare( 'DROP TABLE IF EXISTS %i', $table_name ) );
			wp_cache_delete( 'table_exists_metrics_hourly', 'pulseinspector_migrator' );
		}
	}

	/**
	 * Creates or updates a single allowlisted table via dbDelta.
	 *
	 * @param string $suffix Allowlisted table suffix.
	 * @return void
	 */
	public static function migrate_table( string $suffix ): void {
		if ( ! function_exists( 'dbDelta' ) ) {
			require_once ABSPATH . 'wp-admin/includes/upgrade.php';
		}

		$schema = self::get_table_schema( $suffix );
		if ( '' !== $schema ) {
			dbDelta( $schema );
			wp_cache_delete( 'table_exists_' . $suffix, 'pulseinspector_migrator' );
		}
	}

	/**
	 * Returns the dbDelta CREATE TABLE SQL for an allowlisted table suffix.
	 *
	 * @param string $suffix Table suffix.
	 * @return string
	 */
	private static function get_table_schema( string $suffix ): string {
		global $wpdb;

		$charset_collate = $wpdb->get_charset_collate();
		$table_name      = self::get_table_name( $suffix );

		if ( 'metrics_hourly' === $suffix ) {
			return "CREATE TABLE {$table_name} (
				id bigint unsigned NOT NULL AUTO_INCREMENT,
				hour_bucket datetime NOT NULL,
				total_hits int unsigned NOT NULL DEFAULT 0,
				bot_hits int unsigned NOT NULL DEFAULT 0,
				blocked_hits int unsigned NOT NULL DEFAULT 0,
				search_hits int unsigned NOT NULL DEFAULT 0,
				login_hits int unsigned NOT NULL DEFAULT 0,
				xmlrpc_hits int unsigned NOT NULL DEFAULT 0,
				woo_filter_hits int unsigned NOT NULL DEFAULT 0,
				ajax_hits int unsigned NOT NULL DEFAULT 0,
				sample_count int unsigned NOT NULL DEFAULT 0,
				avg_php_ms double NOT NULL DEFAULT 0,
				peak_ram_kb int unsigned NOT NULL DEFAULT 0,
				avg_sql_count double NOT NULL DEFAULT 0,
				created_at datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
				PRIMARY KEY  (id),
				UNIQUE KEY idx_hour_bucket (hour_bucket)
			) {$charset_collate};";
		}

		if ( 'events' === $suffix ) {
			return "CREATE TABLE {$table_name} (
				id bigint unsigned NOT NULL AUTO_INCREMENT,
				severity varchar(16) NOT NULL DEFAULT 'info',
				module varchar(32) NOT NULL DEFAULT 'core',
				event_code varchar(64) NOT NULL,
				message varchar(500) NOT NULL,
				context text NULL,
				created_at datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
				PRIMARY KEY  (id),
				KEY idx_created_at (created_at),
				KEY idx_module_severity (module, severity)
			) {$charset_collate};";
		}

		if ( 'file_hashes' === $suffix ) {
			return "CREATE TABLE {$table_name} (
				id bigint unsigned NOT NULL AUTO_INCREMENT,
				file_path varchar(191) NOT NULL,
				file_hash char(64) NOT NULL,
				file_size bigint unsigned NOT NULL DEFAULT 0,
				file_mtime int unsigned NOT NULL DEFAULT 0,
				status varchar(32) NOT NULL DEFAULT 'ok',
				checked_at datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
				PRIMARY KEY  (id),
				UNIQUE KEY idx_file_path (file_path),
				KEY idx_status (status)
			) {$charset_collate};";
		}

		return '';
	}

	/**
	 * Checks whether a specific PulseInspector table exists in the database.
	 *
	 * @param string $suffix Allowlisted table suffix.
	 * @return bool
	 */
	public static function table_exists( string $suffix ): bool {
		global $wpdb;

		$table_name = self::get_table_name( $suffix );
		$cache_key  = 'table_exists_' . $suffix;
		$found      = false;
		$cached     = wp_cache_get( $cache_key, 'pulseinspector_migrator', false, $found );

		if ( $found && is_bool( $cached ) ) {
			return $cached;
		}

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery -- Checking existence of custom plugin table.
		$table_found = $wpdb->get_var(
			$wpdb->prepare(
				'SELECT TABLE_NAME FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = %s LIMIT 1',
				$table_name
			)
		);

		$exists = ( $table_found === $table_name );
		wp_cache_set( $cache_key, $exists, 'pulseinspector_migrator', 300 );

		return $exists;
	}

	/**
	 * Returns existence status for all PulseInspector database tables.
	 *
	 * @return array<string, array<string, mixed>>
	 */
	public static function get_tables_status(): array {
		$status = array();

		foreach ( self::ALLOWED_TABLES as $suffix ) {
			$status[ $suffix ] = array(
				'name'   => self::get_table_name( $suffix ),
				'exists' => self::table_exists( $suffix ),
			);
		}

		return $status;
	}

	/**
	 * Drops all allowlisted PulseInspector tables.
	 *
	 * @return void
	 */
	public static function drop_all_tables(): void {
		global $wpdb;

		foreach ( self::ALLOWED_TABLES as $suffix ) {
			$table_name = self::get_table_name( $suffix );

			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.DirectDatabaseQuery.SchemaChange -- Clean removal of allowlisted custom plugin table on uninstall.
			$wpdb->query( $wpdb->prepare( 'DROP TABLE IF EXISTS %i', $table_name ) );

			wp_cache_delete( 'table_exists_' . $suffix, 'pulseinspector_migrator' );
		}
	}
}
