<?php
/**
 * Plugin activation handler and default option definitions.
 *
 * @package PulseInspector\Core
 */

namespace PulseInspector\Core;

defined( 'ABSPATH' ) || exit;

/**
 * Class Activator
 */
final class Activator {

	/**
	 * Option name for unified plugin settings.
	 *
	 * @var string
	 */
	public const OPTION_SETTINGS = 'pulseinspector_settings';

	/**
	 * Option name for SafeRollback state and backup storage.
	 *
	 * @var string
	 */
	public const OPTION_ROLLBACK_STATE = 'pulseinspector_rollback_state';

	/**
	 * Option name for the last captured environment snapshot.
	 *
	 * @var string
	 */
	public const OPTION_LAST_SNAPSHOT = 'pulseinspector_last_snapshot';

	/**
	 * Returns the default settings array for pulseinspector_settings.
	 * Telemetry is strictly Opt-In (false by default).
	 *
	 * @return array<string, mixed>
	 */
	public static function get_default_settings(): array {
		return array(
			'version'               => defined( 'PULSEINSPECTOR_VERSION' ) ? PULSEINSPECTOR_VERSION : '1.0.0',
			'telemetry_opt_in'      => false,
			'server_stack_override' => 'auto',
			'ui_language'           => 'auto',
			'modules'               => array(
				'shield'    => false,
				'radar'     => false,
				'integrity' => false,
				'telemetry' => false,
			),
			'shield'                => array(
				'preset'                  => 'none',
				'block_ai_seo_bots'       => false,
				'bot_whitelist'           => '',
				'xmlrpc_mode'             => 'off',
				'block_search_flood'      => false,
				'strict_query_filter'     => false,
				'protect_uploads_php'     => false,
				'protect_sensitive_files' => false,
				'disable_file_editor'     => false,
				'hide_wp_version'         => false,
				'block_user_enumeration'  => false,
				'login_limiter_enabled'   => false,
				'login_max_attempts'      => 5,
				'login_lockout_minutes'   => 15,
				'admin_whitelist_ips'     => array(),
			),
			'radar'                 => array(
				'sample_rate'     => 50,
				'retention_days'  => 14,
				'flush_threshold' => 10,
			),
			'integrity'             => array(
				'approved_admins' => array(),
			),
		);
	}

	/**
	 * Returns the default SafeRollback state array.
	 * Production state is kept strictly separate from planned crash-test results.
	 *
	 * @return array<string, mixed>
	 */
	public static function get_default_rollback_state(): array {
		return array(
			'status'           => 'idle',
			'backup_content'   => '',
			'backup_sha256'    => '',
			'backup_existed'   => true,
			'current_sha256'   => '',
			'applied_at'       => 0,
			'expires_at'       => 0,
			'token_hash'       => '',
			'last_result'      => '',
			'last_http_status' => 0,
			'last_checked_at'  => 0,
			'last_crash_test'  => array(
				'status'          => '',
				'http_status'     => 0,
				'tested_at'       => 0,
				'verified_sha256' => '',
			),
		);
	}

	/**
	 * Returns the default snapshot array.
	 *
	 * @return array<string, mixed>
	 */
	public static function get_default_last_snapshot(): array {
		return array(
			'captured_at' => 0,
			'environment' => array(),
		);
	}

	/**
	 * Runs on plugin activation.
	 *
	 * @return void
	 */
	public static function activate(): void {
		if ( ! function_exists( 'pulseinspector_meets_requirements' ) || ! pulseinspector_meets_requirements() ) {
			deactivate_plugins( PULSEINSPECTOR_BASENAME );
			wp_die(
				esc_html__( 'PulseInspector could not be activated because your PHP or WordPress version is below the minimum requirement.', 'pulseinspector' ),
				esc_html__( 'Plugin Activation Error', 'pulseinspector' ),
				array( 'back_link' => true )
			);
		}

		// Initialize core options without bloating autoloaded memory for state/snapshots.
		if ( false === get_option( self::OPTION_SETTINGS, false ) ) {
			add_option( self::OPTION_SETTINGS, self::get_default_settings(), '', true );
		} else {
			$merged            = Plugin::get_settings();
			$merged['version'] = PULSEINSPECTOR_VERSION;
			update_option( self::OPTION_SETTINGS, $merged, true );
		}

		if ( false === get_option( self::OPTION_ROLLBACK_STATE, false ) ) {
			add_option( self::OPTION_ROLLBACK_STATE, self::get_default_rollback_state(), '', false );
		}

		if ( false === get_option( self::OPTION_LAST_SNAPSHOT, false ) ) {
			add_option( self::OPTION_LAST_SNAPSHOT, self::get_default_last_snapshot(), '', false );
		}

		// Create / migrate versioned database tables.
		Migrator::migrate();

		// Schedule daily event log rotation cron.
		if ( ! wp_next_scheduled( Logger::CRON_HOOK ) ) {
			wp_schedule_event( time() + HOUR_IN_SECONDS, 'daily', Logger::CRON_HOOK );
		}

		// Capture initial environment snapshot.
		$environment = new Environment();
		$environment->capture_snapshot();

		// Record activation event.
		$logger = new Logger();
		$logger->log(
			'info',
			'core',
			'plugin_activated',
			'PulseInspector plugin activated.',
			array(
				'version'    => PULSEINSPECTOR_VERSION,
				'db_version' => PULSEINSPECTOR_DB_VERSION,
				'php'        => PHP_VERSION,
			)
		);
	}
}
