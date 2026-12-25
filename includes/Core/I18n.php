<?php
/**
 * Internationalization manager for PulseInspector (EN / RU / UK).
 * Loads bundled .l10n.php / .mo files from languages/ respecting WordPress locale or user override.
 * Compatible with WordPress 6.2 through 7.2 (including WP_Translation_Controller).
 *
 * @package PulseInspector\Core
 */

namespace PulseInspector\Core;

defined( 'ABSPATH' ) || exit;

/**
 * Class I18n
 */
final class I18n {

	/**
	 * Text domain slug.
	 *
	 * @var string
	 */
	public const TEXT_DOMAIN = 'pulseinspector';

	/**
	 * Allowlisted UI language choices.
	 *
	 * @var array<int, string>
	 */
	private const ALLOWED_LANGUAGES = array(
		'auto',
		'en_US',
		'ru_RU',
		'uk',
	);

	/**
	 * Registers translation loading hooks safely on init (WP 6.7+ compliant).
	 *
	 * @return void
	 */
	public function register_hooks(): void {
		add_action( 'init', array( $this, 'load_translations' ), 1 );
		add_filter( 'plugin_locale', array( $this, 'filter_plugin_locale' ), 10, 2 );
		add_filter( 'pre_load_textdomain', array( $this, 'maybe_short_circuit_english' ), 10, 2 );
	}

	/**
	 * Returns allowlisted language switcher options.
	 *
	 * @return array<string, string>
	 */
	public static function get_language_options(): array {
		return array(
			'auto'  => __( 'Auto (WordPress language)', 'pulseinspector' ),
			'ru_RU' => 'Русский',
			'uk'    => 'Українська',
			'en_US' => 'English',
		);
	}

	/**
	 * Sanitizes a UI language choice against the allowlist.
	 *
	 * @param string $language Raw language setting.
	 * @return string
	 */
	public static function sanitize_language( string $language ): string {
		$clean = sanitize_text_field( $language );

		if ( in_array( $clean, self::ALLOWED_LANGUAGES, true ) ) {
			return $clean;
		}

		return 'auto';
	}

	/**
	 * Resolves the active locale for PulseInspector based on pulseinspector_settings['ui_language'] or WP locale.
	 *
	 * @return string One of: en_US, ru_RU, uk.
	 */
	public static function resolve_locale(): string {
		$settings = Plugin::get_settings();
		$choice   = isset( $settings['ui_language'] ) && is_string( $settings['ui_language'] )
			? self::sanitize_language( $settings['ui_language'] )
			: 'auto';

		if ( 'auto' !== $choice ) {
			return $choice;
		}

		$wp_locale = function_exists( 'determine_locale' ) ? determine_locale() : get_locale();
		$lower     = is_string( $wp_locale ) ? strtolower( $wp_locale ) : '';

		if ( 0 === strpos( $lower, 'ru' ) ) {
			return 'ru_RU';
		}

		if ( 0 === strpos( $lower, 'uk' ) ) {
			return 'uk';
		}

		return 'en_US';
	}

	/**
	 * Overrides the plugin locale strictly for the pulseinspector text domain when a manual language is chosen.
	 *
	 * @param string $locale Current WordPress locale.
	 * @param string $domain Text domain.
	 * @return string
	 */
	public function filter_plugin_locale( string $locale, string $domain ): string {
		if ( self::TEXT_DOMAIN !== $domain ) {
			return $locale;
		}

		return self::resolve_locale();
	}

	/**
	 * Prevents WordPress JIT textdomain loading when administrator explicitly selects English.
	 *
	 * @param string|bool|null $override Pre-load override value.
	 * @param string           $domain   Text domain being loaded.
	 * @return string|bool|null
	 */
	public function maybe_short_circuit_english( $override, string $domain ) {
		if ( self::TEXT_DOMAIN !== $domain ) {
			return $override;
		}

		if ( 'en_US' === self::resolve_locale() ) {
			return true;
		}

		return $override;
	}

	/**
	 * Loads the appropriate translation file for the active locale without warnings when local .mo/.l10n.php files are absent.
	 * Supports both WordPress.org language packs (WP_LANG_DIR/plugins/) and optional bundled languages/ files.
	 *
	 * @return void
	 */
	public function load_translations(): void {
		$settings = Plugin::get_settings();
		$choice   = isset( $settings['ui_language'] ) && is_string( $settings['ui_language'] )
			? self::sanitize_language( $settings['ui_language'] )
			: 'auto';

		$locale = self::resolve_locale();

		// When Administrator explicitly picks English, unload any active translation cleanly.
		if ( 'en_US' === $locale ) {
			unload_textdomain( self::TEXT_DOMAIN, false );
			return;
		}

		$candidates = array();
		if ( defined( 'WP_LANG_DIR' ) && is_string( WP_LANG_DIR ) && '' !== WP_LANG_DIR ) {
			$lang_plugins_dir = rtrim( WP_LANG_DIR, '/\\' ) . '/plugins/';
			$candidates[]     = $lang_plugins_dir . self::TEXT_DOMAIN . '-' . $locale . '.l10n.php';
			$candidates[]     = $lang_plugins_dir . self::TEXT_DOMAIN . '-' . $locale . '.mo';
		}
		$candidates[] = PULSEINSPECTOR_PATH . 'languages/' . self::TEXT_DOMAIN . '-' . $locale . '.l10n.php';
		$candidates[] = PULSEINSPECTOR_PATH . 'languages/' . self::TEXT_DOMAIN . '-' . $locale . '.mo';

		$found_file = '';
		foreach ( $candidates as $candidate ) {
			if ( is_file( $candidate ) && is_readable( $candidate ) ) {
				$found_file = $candidate;
				break;
			}
		}

		if ( 'auto' === $choice ) {
			// In auto mode, let WordPress.org JIT loader handle WP_LANG_DIR; load local fallback only if present and needed.
			if ( '' !== $found_file && ! is_textdomain_loaded( self::TEXT_DOMAIN ) ) {
				$mo_path = ( '.l10n.php' === substr( $found_file, -9 ) )
					? substr( $found_file, 0, -9 ) . '.mo'
					: $found_file;
				load_textdomain( self::TEXT_DOMAIN, $mo_path );
			}
			return;
		}

		// Manual non-English override: unload previous locale and load the requested language pack if installed.
		unload_textdomain( self::TEXT_DOMAIN, false );

		if ( '' !== $found_file ) {
			$mo_path = ( '.l10n.php' === substr( $found_file, -9 ) )
				? substr( $found_file, 0, -9 ) . '.mo'
				: $found_file;
			load_textdomain( self::TEXT_DOMAIN, $mo_path );
		}
	}
}
