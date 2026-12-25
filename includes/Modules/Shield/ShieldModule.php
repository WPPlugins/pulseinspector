<?php
/**
 * Shield Module ("Shield at the Edge") — pre-PHP .htaccess filtering, PHP hardening, and login limiter.
 * Loaded strictly on demand when pulseinspector_settings['modules']['shield'] is true.
 *
 * @package PulseInspector\Modules\Shield
 */

namespace PulseInspector\Modules\Shield;

use PulseInspector\Core\ModuleInterface;
use PulseInspector\Core\Plugin;

defined( 'ABSPATH' ) || exit;

/**
 * Class ShieldModule
 */
final class ShieldModule implements ModuleInterface {

	/**
	 * Allowlisted protection preset keys.
	 *
	 * @var array<int, string>
	 */
	private const ALLOWED_PRESETS = array(
		'soft',
		'optimal',
		'strict',
	);

	/**
	 * Returns the unique module slug.
	 *
	 * @return string
	 */
	public function get_slug(): string {
		return 'shield';
	}

	/**
	 * Returns the human-readable module name.
	 *
	 * @return string
	 */
	public function get_name(): string {
		return __( 'Shield at the Edge', 'pulseinspector' );
	}

	/**
	 * Shield starts disabled until the user selects a preset or enables it.
	 *
	 * @return bool
	 */
	public function is_default_enabled(): bool {
		return false;
	}

	/**
	 * Boots PHP-layer hardening and login rate limiter hooks.
	 *
	 * @param Plugin $plugin Core plugin container.
	 * @return void
	 */
	public function boot( Plugin $plugin ): void {
		$settings = Plugin::get_settings();
		$config   = isset( $settings['shield'] ) && is_array( $settings['shield'] ) ? $settings['shield'] : array();

		$hardening = new Hardening( $config );
		$hardening->register_hooks();

		$limiter = new LoginLimiter( $config, $plugin->get_logger() );
		$limiter->register_hooks();
	}

	/**
	 * Returns metadata and rule configurations for the 3 one-click protection presets.
	 *
	 * @return array<string, array<string, mixed>>
	 */
	public static function get_presets(): array {
		return array(
			'soft'    => array(
				'key'         => 'soft',
				'title'       => __( 'Soft (Compatible)', 'pulseinspector' ),
				'badge'       => __( 'Safest', 'pulseinspector' ),
				'description' => __( 'Blocks aggressive AI/SEO bots, protects wp-content/uploads and sensitive files, disables XML-RPC pingbacks softly, enables PHP hardening, and limits login brute force (7 attempts).', 'pulseinspector' ),
				'config'      => array(
					'preset'                  => 'soft',
					'block_ai_seo_bots'       => true,
					'xmlrpc_mode'             => 'soft',
					'block_search_flood'      => false,
					'strict_query_filter'     => false,
					'protect_uploads_php'     => true,
					'protect_sensitive_files' => true,
					'disable_file_editor'     => true,
					'hide_wp_version'         => true,
					'block_user_enumeration'  => true,
					'login_limiter_enabled'   => true,
					'login_max_attempts'      => 7,
					'login_lockout_minutes'   => 15,
				),
			),
			'optimal' => array(
				'key'         => 'optimal',
				'title'       => __( 'Optimal for Shared Hosting (Recommended)', 'pulseinspector' ),
				'badge'       => __( 'Recommended', 'pulseinspector' ),
				'description' => __( 'Best CPU/RAM savings: blocks AI/SEO crawlers, returns HTTP 403 for /xmlrpc.php before PHP, stops search (?s=) floods safely for WooCommerce and REST API, hardens PHP, and limits logins (5 attempts).', 'pulseinspector' ),
				'config'      => array(
					'preset'                  => 'optimal',
					'block_ai_seo_bots'       => true,
					'xmlrpc_mode'             => 'block',
					'block_search_flood'      => true,
					'strict_query_filter'     => false,
					'protect_uploads_php'     => true,
					'protect_sensitive_files' => true,
					'disable_file_editor'     => true,
					'hide_wp_version'         => true,
					'block_user_enumeration'  => true,
					'login_limiter_enabled'   => true,
					'login_max_attempts'      => 5,
					'login_lockout_minutes'   => 15,
				),
			),
			'strict'  => array(
				'key'         => 'strict',
				'title'       => __( 'Strict', 'pulseinspector' ),
				'badge'       => __( 'Maximum', 'pulseinspector' ),
				'description' => __( 'Everything in Optimal plus blocks empty User-Agent POST to login/comments, filters obvious exploit query probes before PHP, and enforces stricter login lockouts (3 attempts / 30 min).', 'pulseinspector' ),
				'config'      => array(
					'preset'                  => 'strict',
					'block_ai_seo_bots'       => true,
					'xmlrpc_mode'             => 'block',
					'block_search_flood'      => true,
					'strict_query_filter'     => true,
					'protect_uploads_php'     => true,
					'protect_sensitive_files' => true,
					'disable_file_editor'     => true,
					'hide_wp_version'         => true,
					'block_user_enumeration'  => true,
					'login_limiter_enabled'   => true,
					'login_max_attempts'      => 3,
					'login_lockout_minutes'   => 30,
				),
			),
		);
	}

	/**
	 * Applies one of the 3 presets in 1 click, writing .htaccess rules exclusively via SafeRollback.
	 *
	 * @param string $preset_key Preset key (soft, optimal, strict).
	 * @param Plugin $plugin     Core plugin container.
	 * @return array<string, mixed>
	 */
	public static function apply_preset( string $preset_key, Plugin $plugin ): array {
		$clean_key = sanitize_key( $preset_key );
		if ( ! in_array( $clean_key, self::ALLOWED_PRESETS, true ) ) {
			return array(
				'success' => false,
				'message' => __( 'Invalid protection preset selected.', 'pulseinspector' ),
			);
		}

		$presets  = self::get_presets();
		$preset   = $presets[ $clean_key ];
		$settings = Plugin::get_settings();
		$existing = isset( $settings['shield'] ) && is_array( $settings['shield'] ) ? $settings['shield'] : array();

		$new_shield = array_merge(
			$existing,
			$preset['config'],
			array(
				'bot_whitelist'       => (string) ( $existing['bot_whitelist'] ?? '' ),
				'admin_whitelist_ips' => isset( $existing['admin_whitelist_ips'] ) && is_array( $existing['admin_whitelist_ips'] )
					? $existing['admin_whitelist_ips']
					: array(),
			)
		);

		$rules  = HtaccessBuilder::build( $new_shield );
		$result = $plugin->get_safe_rollback()->apply_rules( $rules );

		if ( empty( $result['success'] ) ) {
			return array(
				'success'         => false,
				'rolled_back'     => ! empty( $result['rolled_back'] ),
				'http_status'     => (int) ( $result['http_status'] ?? 0 ),
				'message'         => sprintf(
					/* translators: %s: Error reason returned by SafeRollback. */
					__( 'Preset was NOT activated because SafeRollback self-test failed: %s', 'pulseinspector' ),
					(string) ( $result['error'] ?? __( 'Unknown error', 'pulseinspector' ) )
				),
			);
		}

		$settings['modules']['shield'] = true;
		$settings['shield']            = $new_shield;
		Plugin::save_settings( $settings );

		$plugin->get_logger()->log(
			'info',
			'shield',
			'preset_applied_' . $clean_key,
			sprintf( 'Shield preset "%s" applied via SafeRollback (awaiting 10-minute confirmation).', $clean_key ),
			array(
				'preset'      => $clean_key,
				'http_status' => 200,
			)
		);

		return array(
			'success'         => true,
			'preset'          => $clean_key,
			'http_status'     => 200,
			'expires_at'      => (int) ( $result['expires_at'] ?? 0 ),
			'emergency_url'   => (string) ( $result['emergency_url'] ?? '' ),
			'message'         => sprintf(
				/* translators: %s: Applied preset name. */
				__( 'Shield preset "%s" is now active! Please verify your site and confirm within 10 minutes to keep the changes.', 'pulseinspector' ),
				(string) $preset['title']
			),
		);
	}

	/**
	 * Updates the custom User-Agent whitelist and reapplies .htaccess rules via SafeRollback if Shield is active.
	 *
	 * @param string $raw_whitelist Raw textarea input.
	 * @param Plugin $plugin        Core plugin container.
	 * @return array<string, mixed>
	 */
	public static function save_bot_whitelist( string $raw_whitelist, Plugin $plugin ): array {
		$tokens   = HtaccessBuilder::parse_whitelist( $raw_whitelist );
		$clean    = implode( ', ', $tokens );
		$settings = Plugin::get_settings();

		$settings['shield']['bot_whitelist'] = $clean;

		if ( ! empty( $settings['modules']['shield'] ) ) {
			$rules  = HtaccessBuilder::build( $settings['shield'] );
			$result = $plugin->get_safe_rollback()->apply_rules( $rules );

			if ( empty( $result['success'] ) ) {
				return array(
					'success' => false,
					'message' => sprintf(
						/* translators: %s: SafeRollback error message. */
						__( 'Whitelist was not applied because SafeRollback self-test failed: %s', 'pulseinspector' ),
						(string) ( $result['error'] ?? '' )
					),
				);
			}
		}

		Plugin::save_settings( $settings );

		$plugin->get_logger()->log(
			'info',
			'shield',
			'bot_whitelist_updated',
			'Updated Shield User-Agent whitelist.',
			array( 'count' => count( $tokens ) )
		);

		return array(
			'success' => true,
			'message' => ! empty( $settings['modules']['shield'] )
				? __( 'User-Agent whitelist saved and .htaccess updated via SafeRollback. Please confirm within 10 minutes.', 'pulseinspector' )
				: __( 'User-Agent whitelist saved. It will take effect when you enable a Shield preset.', 'pulseinspector' ),
		);
	}

	/**
	 * Disables the Shield module and removes the # BEGIN PulseInspector block from .htaccess cleanly.
	 *
	 * @param Plugin $plugin Core plugin container.
	 * @return array<string, mixed>
	 */
	public static function disable( Plugin $plugin ): array {
		$removed  = $plugin->get_safe_rollback()->remove_block();
		$settings = Plugin::get_settings();

		$settings['modules']['shield'] = false;
		$settings['shield']['preset']  = 'none';
		Plugin::save_settings( $settings );

		$plugin->get_logger()->log(
			'info',
			'shield',
			'shield_disabled',
			'Shield module disabled and PulseInspector .htaccess block removed.'
		);

		return array(
			'success' => $removed,
			'message' => $removed
				? __( 'Shield module disabled and PulseInspector .htaccess rules cleanly removed.', 'pulseinspector' )
				: __( 'Shield module disabled, but .htaccess could not be updated automatically.', 'pulseinspector' ),
		);
	}
}
