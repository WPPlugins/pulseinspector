<?php
/**
 * Client-Side Opt-In Telemetry Stub (Sprint 4 MVP v1.0).
 * Strictly disabled by default (telemetry_opt_in = false) per WordPress.org Guideline #7.
 * Outbound network transmission is completely disabled until the v1.2 cloud receiver release.
 *
 * @package PulseInspector\Modules\Telemetry
 */

namespace PulseInspector\Modules\Telemetry;

use PulseInspector\Core\Migrator;
use PulseInspector\Core\ModuleInterface;
use PulseInspector\Core\Plugin;
use PulseInspector\Modules\Radar\MetricsRepository;

defined( 'ABSPATH' ) || exit;

/**
 * Class TelemetryModule
 */
final class TelemetryModule implements ModuleInterface {

	/**
	 * Telemetry schema version.
	 *
	 * @var string
	 */
	public const SCHEMA_VERSION = '1.0';

	/**
	 * Returns the unique module slug.
	 *
	 * @return string
	 */
	public function get_slug(): string {
		return 'telemetry';
	}

	/**
	 * Returns the human-readable module name.
	 *
	 * @return string
	 */
	public function get_name(): string {
		return __( 'Opt-In Telemetry', 'pulseinspector' );
	}

	/**
	 * Telemetry is strictly opt-in and always disabled by default.
	 *
	 * @return bool
	 */
	public function is_default_enabled(): bool {
		return false;
	}

	/**
	 * Boots the telemetry module stub.
	 * Performs zero outbound HTTP requests in MVP v1.0 regardless of consent state.
	 *
	 * @param Plugin $plugin Core plugin container.
	 * @return void
	 */
	public function boot( Plugin $plugin ): void {
		// Intentionally a no-op in MVP v1.0: outbound telemetry transport is disabled until v1.2.
		unset( $plugin );
	}

	/**
	 * Returns whether the administrator has opted into anonymous telemetry.
	 *
	 * @return bool
	 */
	public static function is_opted_in(): bool {
		$settings = Plugin::get_settings();
		return ! empty( $settings['telemetry_opt_in'] );
	}

	/**
	 * Persists the administrator's explicit opt-in consent choice in pulseinspector_settings.
	 * Makes zero network requests regardless of the toggle state.
	 *
	 * @param bool   $enabled Whether telemetry consent is enabled.
	 * @param Plugin $plugin  Core plugin container.
	 * @return bool Saved state.
	 */
	public static function set_opt_in( bool $enabled, Plugin $plugin ): bool {
		$settings                         = Plugin::get_settings();
		$settings['telemetry_opt_in']     = $enabled;
		$settings['modules']['telemetry'] = $enabled;
		Plugin::save_settings( $settings );

		$plugin->get_logger()->log(
			'info',
			'telemetry',
			'telemetry_opt_in_updated',
			sprintf( 'Anonymous telemetry opt-in preference updated to %s.', $enabled ? 'enabled' : 'disabled' ),
			array(
				'enabled' => $enabled ? 1 : 0,
			)
		);

		return $enabled;
	}

	/**
	 * Builds a strictly anonymized JSON-ready preview payload containing zero PII.
	 * Never includes domains, URLs, IP addresses, emails, usernames, or filesystem paths.
	 *
	 * @param Plugin $plugin Core plugin container.
	 * @return array<string, mixed>
	 */
	public static function build_anonymized_payload( Plugin $plugin ): array {
		global $wpdb;

		$settings = Plugin::get_settings();
		$env      = $plugin->get_environment()->get_report( false );

		$wp_raw   = (string) get_bloginfo( 'version' );
		$wp_minor = preg_match( '/^(\d+\.\d+)/', $wp_raw, $wp_m ) ? $wp_m[1] : 'unknown';

		$db_info   = method_exists( $wpdb, 'db_server_info' ) ? (string) $wpdb->db_server_info() : '';
		$db_engine = false !== stripos( $db_info, 'mariadb' ) ? 'MariaDB' : 'MySQL';
		$db_raw    = method_exists( $wpdb, 'db_version' ) ? (string) $wpdb->db_version() : '';
		$db_minor  = preg_match( '/^(\d+\.\d+)/', $db_raw, $db_m ) ? $db_m[1] : 'unknown';

		$active_modules = array();
		$modules_map    = isset( $settings['modules'] ) && is_array( $settings['modules'] ) ? $settings['modules'] : array();
		foreach ( array( 'shield', 'radar', 'integrity', 'telemetry' ) as $slug ) {
			if ( ! empty( $modules_map[ $slug ] ) ) {
				$active_modules[] = $slug;
			}
		}

		$metrics_24h = array(
			'total_hits'    => 0,
			'bot_hits'      => 0,
			'blocked_hits'  => 0,
			'avg_php_ms'    => 0.0,
			'peak_ram_mb'   => 0.0,
			'avg_sql_count' => 0.0,
		);

		if ( Migrator::table_exists( 'metrics_hourly' ) ) {
			$repo    = new MetricsRepository();
			$series  = $repo->get_series( '24h' );
			$summary = isset( $series['summary'] ) && is_array( $series['summary'] ) ? $series['summary'] : array();

			$metrics_24h = array(
				'total_hits'    => (int) ( $summary['total_hits'] ?? 0 ),
				'bot_hits'      => (int) ( $summary['bot_hits'] ?? 0 ),
				'blocked_hits'  => (int) ( $summary['blocked_hits'] ?? 0 ),
				'avg_php_ms'    => round( (float) ( $summary['avg_php_ms'] ?? 0.0 ), 1 ),
				'peak_ram_mb'   => round( (float) ( $summary['peak_ram_mb'] ?? 0.0 ), 1 ),
				'avg_sql_count' => round( (float) ( $summary['avg_sql_count'] ?? 0.0 ), 1 ),
			);
		}

		$opcache_audit = isset( $env['speed_audit']['opcache'] ) && is_array( $env['speed_audit']['opcache'] ) ? $env['speed_audit']['opcache'] : array();
		$static_probe  = isset( $env['static_probe'] ) && is_array( $env['static_probe'] ) ? $env['static_probe'] : array();
		$web_server    = isset( $env['web_server'] ) && is_array( $env['web_server'] ) ? $env['web_server'] : array();
		$php_info      = isset( $env['php'] ) && is_array( $env['php'] ) ? $env['php'] : array();
		$cf_info       = isset( $env['cloudflare'] ) && is_array( $env['cloudflare'] ) ? $env['cloudflare'] : array();
		$woo_info      = isset( $env['woocommerce'] ) && is_array( $env['woocommerce'] ) ? $env['woocommerce'] : array();

		return array(
			'schema_version'   => self::SCHEMA_VERSION,
			'plugin_version'   => PULSEINSPECTOR_VERSION,
			'transport_status' => 'disabled_until_v1_2',
			'opt_in_enabled'   => ! empty( $settings['telemetry_opt_in'] ),
			'environment'      => array(
				'php_version'          => PHP_MAJOR_VERSION . '.' . PHP_MINOR_VERSION,
				'wp_version'           => $wp_minor,
				'db_engine'            => $db_engine,
				'db_version'           => $db_minor,
				'server_stack'         => sanitize_key( (string) ( $web_server['effective_stack'] ?? ( $web_server['stack'] ?? 'unknown' ) ) ),
				'php_handler'          => sanitize_text_field( (string) ( $php_info['handler_label'] ?? 'unknown' ) ),
				'http_protocol'        => sanitize_text_field( (string) ( $static_probe['protocol'] ?? 'unknown' ) ),
				'cloudflare_detected'  => ! empty( $cf_info['detected'] ),
				'woocommerce_active'   => ! empty( $woo_info['active'] ),
				'opcache_enabled'      => ! empty( $opcache_audit['enabled'] ),
				'object_cache_enabled' => (bool) wp_using_ext_object_cache(),
			),
			'configuration'    => array(
				'language_mode'  => sanitize_text_field( (string) ( $settings['ui_language'] ?? 'auto' ) ),
				'active_modules' => $active_modules,
				'shield_preset'  => sanitize_key( (string) ( $settings['shield']['preset'] ?? 'none' ) ),
			),
			'metrics_24h'      => $metrics_24h,
		);
	}
}
