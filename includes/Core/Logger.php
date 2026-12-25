<?php
/**
 * Bounded event logger with 1,000-row and 7-day retention limits.
 *
 * @package PulseInspector\Core
 */

namespace PulseInspector\Core;

defined( 'ABSPATH' ) || exit;

/**
 * Class Logger
 */
final class Logger {

	/**
	 * WP-Cron hook for scheduled log rotation.
	 *
	 * @var string
	 */
	public const CRON_HOOK = 'pulseinspector_prune_events';

	/**
	 * Maximum rows permitted in the events table.
	 *
	 * @var int
	 */
	public const MAX_ROWS = 1000;

	/**
	 * Maximum event retention window in days.
	 *
	 * @var int
	 */
	public const RETENTION_DAYS = 7;

	/**
	 * Object cache group for logger queries.
	 *
	 * @var string
	 */
	private const CACHE_GROUP = 'pulseinspector_logger';

	/**
	 * Allowed severity levels.
	 *
	 * @var array<int, string>
	 */
	private const ALLOWED_SEVERITIES = array(
		'info',
		'warning',
		'error',
		'critical',
	);

	/**
	 * Allowed module identifiers.
	 *
	 * @var array<int, string>
	 */
	private const ALLOWED_MODULES = array(
		'core',
		'rollback',
		'shield',
		'radar',
		'integrity',
		'telemetry',
		'admin',
	);

	/**
	 * Sensitive context key fragments stripped before persistence.
	 *
	 * @var array<int, string>
	 */
	private const REDACTED_KEY_FRAGMENTS = array(
		'token',
		'secret',
		'password',
		'passwd',
		'nonce',
		'cookie',
		'auth',
		'backup_content',
	);

	/**
	 * Registers cron hooks for automatic event log rotation.
	 *
	 * @return void
	 */
	public function register_hooks(): void {
		add_action( self::CRON_HOOK, array( $this, 'prune' ) );

		if ( is_admin() ) {
			add_action( 'admin_init', array( $this, 'ensure_cron_scheduled' ) );
		}
	}

	/**
	 * Ensures the daily log rotation cron event is scheduled.
	 *
	 * @return void
	 */
	public function ensure_cron_scheduled(): void {
		if ( ! wp_next_scheduled( self::CRON_HOOK ) ) {
			wp_schedule_event( time() + HOUR_IN_SECONDS, 'daily', self::CRON_HOOK );
		}
	}

	/**
	 * Records a critical or diagnostic event in {prefix}pulseinspector_events.
	 * Enforces the 1,000-row ceiling immediately when exceeded.
	 *
	 * @param string               $severity   One of: info, warning, error, critical.
	 * @param string               $module     Module identifier.
	 * @param string               $event_code Machine-readable event code.
	 * @param string               $message    Human-readable message (max 500 chars).
	 * @param array<string, mixed> $context    Optional sanitized metadata.
	 * @return bool
	 */
	public function log(
		string $severity,
		string $module,
		string $event_code,
		string $message,
		array $context = array()
	): bool {
		global $wpdb;

		if ( ! Migrator::table_exists( 'events' ) ) {
			return false;
		}

		$clean_severity = in_array( $severity, self::ALLOWED_SEVERITIES, true ) ? $severity : 'info';
		$clean_module   = in_array( $module, self::ALLOWED_MODULES, true ) ? $module : 'core';
		$clean_code     = substr( sanitize_key( $event_code ), 0, 64 );
		$clean_message  = substr( sanitize_text_field( $message ), 0, 500 );

		if ( '' === $clean_code ) {
			$clean_code = 'event';
		}

		$encoded_context = null;
		if ( ! empty( $context ) ) {
			$sanitized_context = $this->sanitize_context( $context );
			$json              = wp_json_encode( $sanitized_context );
			if ( is_string( $json ) ) {
				$encoded_context = substr( $json, 0, 4096 );
			}
		}

		$table = Migrator::get_table_name( 'events' );

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery -- Inserting into custom plugin events table.
		$inserted = $wpdb->insert(
			$table,
			array(
				'severity'   => $clean_severity,
				'module'     => $clean_module,
				'event_code' => $clean_code,
				'message'    => $clean_message,
				'context'    => $encoded_context,
				'created_at' => gmdate( 'Y-m-d H:i:s' ),
			),
			array(
				'%s',
				'%s',
				'%s',
				'%s',
				'%s',
				'%s',
			)
		);

		$this->invalidate_cache();

		if ( false === $inserted ) {
			return false;
		}

		if ( $this->get_count( true ) > self::MAX_ROWS ) {
			$this->prune();
		}

		return true;
	}

	/**
	 * Prunes events older than RETENTION_DAYS and trims excess rows beyond MAX_ROWS.
	 *
	 * @return int Total number of deleted rows.
	 */
	public function prune(): int {
		global $wpdb;

		if ( ! Migrator::table_exists( 'events' ) ) {
			return 0;
		}

		$table   = Migrator::get_table_name( 'events' );
		$deleted = 0;

		// 1. Delete rows older than 7 days.
		$cutoff_date = gmdate( 'Y-m-d H:i:s', time() - ( self::RETENTION_DAYS * DAY_IN_SECONDS ) );

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Time-based rotation of custom plugin events table.
		$age_deleted = $wpdb->query(
			$wpdb->prepare(
				'DELETE FROM %i WHERE created_at < %s',
				$table,
				$cutoff_date
			)
		);

		if ( is_int( $age_deleted ) && $age_deleted > 0 ) {
			$deleted += $age_deleted;
		}

		// 2. Enforce hard ceiling of MAX_ROWS (1,000 rows).
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Counting rows for hard cap enforcement.
		$total = (int) $wpdb->get_var(
			$wpdb->prepare(
				'SELECT COUNT(*) FROM %i',
				$table
			)
		);

		if ( $total > self::MAX_ROWS ) {
			$offset = self::MAX_ROWS - 1;

			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Determining boundary ID for row cap.
			$cutoff_id = (int) $wpdb->get_var(
				$wpdb->prepare(
					'SELECT id FROM %i ORDER BY id DESC LIMIT 1 OFFSET %d',
					$table,
					$offset
				)
			);

			if ( $cutoff_id > 0 ) {
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Trimming oldest rows beyond 1,000 cap.
				$cap_deleted = $wpdb->query(
					$wpdb->prepare(
						'DELETE FROM %i WHERE id < %d',
						$table,
						$cutoff_id
					)
				);

				if ( is_int( $cap_deleted ) && $cap_deleted > 0 ) {
					$deleted += $cap_deleted;
				}
			}
		}

		$this->invalidate_cache();

		return $deleted;
	}

	/**
	 * Retrieves recent events from {prefix}pulseinspector_events.
	 *
	 * @param int $limit Number of rows to fetch (1..100).
	 * @return array<int, array<string, mixed>>
	 */
	public function get_recent( int $limit = 20 ): array {
		global $wpdb;

		if ( ! Migrator::table_exists( 'events' ) ) {
			return array();
		}

		$safe_limit = max( 1, min( 100, $limit ) );
		$cache_key  = 'recent_' . $safe_limit;
		$found      = false;
		$cached     = wp_cache_get( $cache_key, self::CACHE_GROUP, false, $found );

		if ( $found && is_array( $cached ) ) {
			return $cached;
		}

		$table = Migrator::get_table_name( 'events' );

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery -- Reading recent rows from custom plugin events table with object cache.
		$rows = $wpdb->get_results(
			$wpdb->prepare(
				'SELECT id, severity, module, event_code, message, context, created_at FROM %i ORDER BY id DESC LIMIT %d',
				$table,
				$safe_limit
			),
			ARRAY_A
		);

		$result = is_array( $rows ) ? $rows : array();
		wp_cache_set( $cache_key, $result, self::CACHE_GROUP, 60 );

		return $result;
	}

	/**
	 * Returns total row count in {prefix}pulseinspector_events.
	 *
	 * @param bool $bypass_cache Whether to skip object cache.
	 * @return int
	 */
	public function get_count( bool $bypass_cache = false ): int {
		global $wpdb;

		if ( ! Migrator::table_exists( 'events' ) ) {
			return 0;
		}

		if ( ! $bypass_cache ) {
			$found  = false;
			$cached = wp_cache_get( 'count', self::CACHE_GROUP, false, $found );
			if ( $found && is_int( $cached ) ) {
				return $cached;
			}
		}

		$table = Migrator::get_table_name( 'events' );

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery -- Counting rows in custom plugin events table with object cache.
		$count = (int) $wpdb->get_var(
			$wpdb->prepare(
				'SELECT COUNT(*) FROM %i',
				$table
			)
		);

		wp_cache_set( 'count', $count, self::CACHE_GROUP, 60 );

		return $count;
	}

	/**
	 * Renders a localized human-readable message on the fly from event_code and context JSON,
	 * falling back cleanly to the stored message for unknown event codes.
	 *
	 * @param array<string, mixed> $event Event row from {prefix}pulseinspector_events.
	 * @return string
	 */
	public static function format_event_message( array $event ): string {
		$code     = isset( $event['event_code'] ) ? sanitize_key( (string) $event['event_code'] ) : '';
		$fallback = isset( $event['message'] ) ? (string) $event['message'] : '';
		$context  = array();

		if ( isset( $event['context'] ) && is_string( $event['context'] ) && '' !== $event['context'] ) {
			$decoded = json_decode( $event['context'], true );
			if ( is_array( $decoded ) ) {
				$context = $decoded;
			}
		}

		if ( 'plugin_activated' === $code ) {
			$ver = isset( $context['version'] ) ? (string) $context['version'] : '';
			if ( '' !== $ver ) {
				return sprintf(
					/* translators: %s: PulseInspector version string. */
					__( 'PulseInspector v%s activated.', 'pulseinspector' ),
					$ver
				);
			}
			return __( 'PulseInspector plugin activated.', 'pulseinspector' );
		}

		if ( 'plugin_deactivated' === $code ) {
			return __( 'PulseInspector plugin deactivated.', 'pulseinspector' );
		}

		if ( 'auto_rollback_triggered' === $code ) {
			$http   = isset( $context['http_status'] ) ? (int) $context['http_status'] : 0;
			$sha_ok = ! empty( $context['sha256_verified'] );
			return $sha_ok
				? sprintf(
					/* translators: %d: HTTP status code returned by loopback self-test. */
					__( 'Loopback self-test returned HTTP %d. Automatic .htaccess rollback verified via SHA-256.', 'pulseinspector' ),
					$http
				)
				: sprintf(
					/* translators: %d: HTTP status code returned by loopback self-test. */
					__( 'Loopback self-test returned HTTP %d. Automatic rollback attempted (SHA-256 verification failed).', 'pulseinspector' ),
					$http
				);
		}

		if ( 'rules_applied_pending' === $code ) {
			return __( 'Rules written to .htaccess and loopback returned HTTP 200. Awaiting 10-minute confirmation.', 'pulseinspector' );
		}

		if ( 'changes_confirmed' === $code ) {
			return __( 'Pending .htaccess changes confirmed by administrator.', 'pulseinspector' );
		}

		if ( 'crash_test_passed' === $code ) {
			$http = isset( $context['http_status'] ) ? (int) $context['http_status'] : 500;
			return sprintf(
				/* translators: %d: HTTP status code caught during crash test. */
				__( 'Controlled SafeRollback crash test passed (caught HTTP %d, SHA-256 verified).', 'pulseinspector' ),
				$http
			);
		}

		if ( 'crash_test_failed' === $code ) {
			$http = isset( $context['http_status'] ) ? (int) $context['http_status'] : 0;
			return sprintf(
				/* translators: %d: HTTP status code received during crash test. */
				__( 'Controlled SafeRollback crash test did not trigger rollback (HTTP %d).', 'pulseinspector' ),
				$http
			);
		}

		if ( 'rollback_manual' === $code ) {
			return __( 'Administrator manually rolled back .htaccess to the previous SHA-256 backup.', 'pulseinspector' );
		}

		if ( 'rollback_confirmation_timeout' === $code ) {
			return __( '10-minute confirmation timer expired. SafeRollback automatically restored the previous .htaccess.', 'pulseinspector' );
		}

		if ( 'rollback_emergency_token' === $code ) {
			return __( 'SafeRollback restored .htaccess via one-time emergency rollback token.', 'pulseinspector' );
		}

		if ( 'rollback_plugin_deactivated' === $code ) {
			return __( 'Unconfirmed .htaccess changes were rolled back on plugin deactivation.', 'pulseinspector' );
		}

		if ( 'rollback_crash_test_cleanup' === $code ) {
			return __( 'Crash test directive cleaned up and original .htaccess restored.', 'pulseinspector' );
		}

		if ( 'server_stack_updated' === $code ) {
			$stack = isset( $context['stack'] ) ? (string) $context['stack'] : 'auto';
			$opts  = Environment::get_stack_options();
			$label = isset( $opts[ $stack ] ) ? $opts[ $stack ] : $stack;
			return sprintf(
				/* translators: %s: Selected web server stack label. */
				__( 'Server stack setting updated to %s.', 'pulseinspector' ),
				$label
			);
		}

		if ( 'preset_applied_soft' === $code ) {
			return __( 'Shield preset "Soft (Compatible)" applied via SafeRollback (awaiting 10-minute confirmation).', 'pulseinspector' );
		}

		if ( 'preset_applied_optimal' === $code ) {
			return __( 'Shield preset "Optimal for Shared Hosting (Recommended)" applied via SafeRollback (awaiting 10-minute confirmation).', 'pulseinspector' );
		}

		if ( 'preset_applied_strict' === $code ) {
			return __( 'Shield preset "Strict" applied via SafeRollback (awaiting 10-minute confirmation).', 'pulseinspector' );
		}

		if ( 'bot_whitelist_updated' === $code ) {
			$cnt = isset( $context['count'] ) ? (int) $context['count'] : 0;
			return sprintf(
				/* translators: %d: Number of allowed User-Agent tokens. */
				__( 'Updated Shield User-Agent whitelist (%d entries).', 'pulseinspector' ),
				$cnt
			);
		}

		if ( 'shield_disabled' === $code ) {
			return __( 'Shield module disabled and PulseInspector .htaccess block removed.', 'pulseinspector' );
		}

		if ( 'login_ip_locked' === $code ) {
			$attempts = isset( $context['attempts'] ) ? (int) $context['attempts'] : 5;
			$minutes  = isset( $context['lockout_min'] ) ? (int) $context['lockout_min'] : 15;
			return sprintf(
				/* translators: 1: Failed login attempt count, 2: Lockout duration in minutes. */
				__( 'Temporarily locked an IP after %1$d failed login attempts (%2$d min).', 'pulseinspector' ),
				$attempts,
				$minutes
			);
		}

		if ( 'radar_enabled' === $code ) {
			return __( 'Load Radar module enabled (hourly traffic aggregation and sampling active).', 'pulseinspector' );
		}

		if ( 'radar_disabled' === $code ) {
			return __( 'Load Radar module disabled.', 'pulseinspector' );
		}

		if ( 'radar_plugin_benchmark' === $code ) {
			$plugins = isset( $context['plugins_count'] ) ? (int) $context['plugins_count'] : 0;
			$ms      = isset( $context['total_ms'] ) ? (float) $context['total_ms'] : 0.0;
			return sprintf(
				/* translators: 1: Active plugin count measured, 2: Total estimated PHP time in ms. */
				__( 'Plugin benchmark completed (%1$d active plugins analyzed, %2$s ms total baseline).', 'pulseinspector' ),
				$plugins,
				number_format_i18n( $ms, 1 )
			);
		}

		if ( 'radar_bg_audit' === $code ) {
			$kb = isset( $context['autoload_kb'] ) ? (float) $context['autoload_kb'] : 0.0;
			return sprintf(
				/* translators: %s: Total autoloaded wp_options size in KB. */
				__( 'Background & DB audit refreshed (autoload weight: %s KB).', 'pulseinspector' ),
				number_format_i18n( $kb, 1 )
			);
		}

		if ( 'integrity_enabled' === $code ) {
			return __( 'Integrity Watchdog module enabled (daily scanning active).', 'pulseinspector' );
		}

		if ( 'integrity_disabled' === $code ) {
			return __( 'Integrity Watchdog module disabled.', 'pulseinspector' );
		}

		if ( 'integrity_scan_clean' === $code ) {
			return __( 'Integrity scan completed with no critical anomalies detected.', 'pulseinspector' );
		}

		if ( 'integrity_scan_alert' === $code ) {
			$alerts = isset( $context['alert_count'] ) ? (int) $context['alert_count'] : 1;
			return sprintf(
				/* translators: %d: Number of integrity alerts found. */
				__( 'Integrity scan finished with %d warning or critical finding(s).', 'pulseinspector' ),
				$alerts
			);
		}

		if ( 'integrity_baseline_accepted' === $code ) {
			return __( 'Administrator accepted current critical file SHA-256 hashes as the new baseline.', 'pulseinspector' );
		}

		if ( 'integrity_admins_approved' === $code ) {
			$cnt = isset( $context['count'] ) ? (int) $context['count'] : 0;
			return sprintf(
				/* translators: %d: Number of approved administrator accounts. */
				__( 'Administrator approved the current list of %d administrator account(s).', 'pulseinspector' ),
				$cnt
			);
		}

		if ( 'telemetry_opt_in_updated' === $code ) {
			$enabled = ! empty( $context['enabled'] );
			return $enabled
				? __( 'Opt-In telemetry preference set to Enabled (outbound transmission remains disabled in MVP v1.0).', 'pulseinspector' )
				: __( 'Opt-In telemetry preference set to Disabled.', 'pulseinspector' );
		}

		if ( 'invalid_htaccess_path' === $code ) {
			return __( 'Refused to access .htaccess outside ABSPATH or via symlink.', 'pulseinspector' );
		}

		if ( 'htaccess_not_writable' === $code ) {
			return __( 'Target .htaccess file is not writable.', 'pulseinspector' );
		}

		if ( 'htaccess_read_failed' === $code ) {
			return __( 'Failed to read .htaccess before applying rules.', 'pulseinspector' );
		}

		if ( 'htaccess_write_failed' === $code ) {
			return __( 'Atomic flock() write to .htaccess failed.', 'pulseinspector' );
		}

		return $fallback;
	}

	/**
	 * Returns a localized human-readable label for an event module slug.
	 *
	 * @param string $module Module slug.
	 * @return string
	 */
	public static function format_module_label( string $module ): string {
		$map = array(
			'core'      => __( 'Core', 'pulseinspector' ),
			'rollback'  => 'SafeRollback',
			'shield'    => __( 'Shield', 'pulseinspector' ),
			'radar'     => __( 'Radar', 'pulseinspector' ),
			'integrity' => __( 'Integrity', 'pulseinspector' ),
			'telemetry' => __( 'Telemetry', 'pulseinspector' ),
			'admin'     => __( 'Admin', 'pulseinspector' ),
		);

		$clean = sanitize_key( $module );

		return isset( $map[ $clean ] ) ? $map[ $clean ] : $module;
	}

	/**
	 * Returns a localized badge label for an event severity level.
	 *
	 * @param string $severity Severity slug.
	 * @return string
	 */
	public static function format_severity_label( string $severity ): string {
		$map = array(
			'info'     => __( 'INFO', 'pulseinspector' ),
			'warning'  => __( 'WARN', 'pulseinspector' ),
			'error'    => __( 'ERROR', 'pulseinspector' ),
			'critical' => __( 'CRIT', 'pulseinspector' ),
		);

		$clean = sanitize_key( $severity );

		return isset( $map[ $clean ] ) ? $map[ $clean ] : strtoupper( $severity );
	}

	/**
	 * Recursively sanitizes context data and redacts sensitive keys.
	 *
	 * @param array<string, mixed> $context Raw context data.
	 * @param int                  $depth   Current recursion depth.
	 * @return array<string, mixed>
	 */
	private function sanitize_context( array $context, int $depth = 0 ): array {
		if ( $depth > 3 ) {
			return array();
		}

		$clean = array();

		foreach ( $context as $key => $value ) {
			$safe_key = sanitize_key( (string) $key );
			if ( '' === $safe_key ) {
				continue;
			}

			if ( $this->is_sensitive_key( $safe_key ) ) {
				$clean[ $safe_key ] = '[redacted]';
				continue;
			}

			if ( is_array( $value ) ) {
				$clean[ $safe_key ] = $this->sanitize_context( $value, $depth + 1 );
			} elseif ( is_bool( $value ) || is_int( $value ) || is_float( $value ) ) {
				$clean[ $safe_key ] = $value;
			} elseif ( is_string( $value ) ) {
				$clean[ $safe_key ] = substr( sanitize_text_field( $value ), 0, 250 );
			}
		}

		return $clean;
	}

	/**
	 * Determines whether a context key name may contain sensitive material.
	 *
	 * @param string $key Sanitized key name.
	 * @return bool
	 */
	private function is_sensitive_key( string $key ): bool {
		$lower = strtolower( $key );

		foreach ( self::REDACTED_KEY_FRAGMENTS as $fragment ) {
			if ( false !== strpos( $lower, $fragment ) ) {
				return true;
			}
		}

		return false;
	}

	/**
	 * Invalidates cached logger results after write or prune operations.
	 *
	 * @return void
	 */
	private function invalidate_cache(): void {
		wp_cache_delete( 'count', self::CACHE_GROUP );
		wp_cache_delete( 'recent_20', self::CACHE_GROUP );
		wp_cache_delete( 'recent_50', self::CACHE_GROUP );
		wp_cache_delete( 'recent_100', self::CACHE_GROUP );
	}
}
