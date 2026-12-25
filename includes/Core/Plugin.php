<?php
/**
 * Core plugin container and modular registry.
 *
 * @package PulseInspector\Core
 */

namespace PulseInspector\Core;

use PulseInspector\Admin\AdminPage;

defined( 'ABSPATH' ) || exit;

/**
 * Class Plugin
 */
final class Plugin {

	/**
	 * Singleton instance.
	 *
	 * @var Plugin|null
	 */
	private static ?Plugin $instance = null;

	/**
	 * Whether the plugin container has already booted.
	 *
	 * @var bool
	 */
	private bool $booted = false;

	/**
	 * Environment detector service.
	 *
	 * @var Environment|null
	 */
	private ?Environment $environment = null;

	/**
	 * Event logger service.
	 *
	 * @var Logger|null
	 */
	private ?Logger $logger = null;

	/**
	 * SafeRollback service.
	 *
	 * @var SafeRollback|null
	 */
	private ?SafeRollback $safe_rollback = null;

	/**
	 * Admin page controller.
	 *
	 * @var AdminPage|null
	 */
	private ?AdminPage $admin_page = null;

	/**
	 * Internationalization service.
	 *
	 * @var I18n|null
	 */
	private ?I18n $i18n = null;

	/**
	 * Registered module class names indexed by module slug.
	 * Stored as strings so disabled modules never trigger autoloading.
	 *
	 * @var array<string, string>
	 */
	private array $module_registry = array();

	/**
	 * Instantiated and booted active modules indexed by slug.
	 *
	 * @var array<string, ModuleInterface>
	 */
	private array $active_modules = array();

	/**
	 * Private constructor for singleton pattern.
	 */
	private function __construct() {
	}

	/**
	 * Returns the singleton Plugin instance.
	 *
	 * @return self
	 */
	public static function instance(): self {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}

		return self::$instance;
	}

	/**
	 * Boots core services, runs schema upgrades if needed, and loads enabled modules.
	 *
	 * @return void
	 */
	public function boot(): void {
		if ( $this->booted ) {
			return;
		}

		$this->booted = true;

		Migrator::maybe_upgrade();

		$this->i18n          = new I18n();
		$this->environment   = new Environment();
		$this->logger        = new Logger();
		$this->safe_rollback = new SafeRollback( $this->logger );

		$this->i18n->register_hooks();
		$this->logger->register_hooks();
		$this->safe_rollback->register_hooks();

		if ( is_admin() ) {
			$this->admin_page = new AdminPage( $this );
			$this->admin_page->register_hooks();
		}

		// Register built-in modules by class name string ONLY (lazy autoload on enable).
		$this->register_module( 'shield', 'PulseInspector\\Modules\\Shield\\ShieldModule' );
		$this->register_module( 'radar', 'PulseInspector\\Modules\\Radar\\RadarModule' );
		$this->register_module( 'integrity', 'PulseInspector\\Modules\\Integrity\\IntegrityModule' );
		$this->register_module( 'telemetry', 'PulseInspector\\Modules\\Telemetry\\TelemetryModule' );

		add_action( 'rest_api_init', array( $this, 'register_rest_routes' ) );

		/**
		 * Fires before active PulseInspector modules are booted.
		 * Modules register their class names here without loading their files.
		 *
		 * @param Plugin $plugin Core plugin container.
		 */
		do_action( 'pulseinspector_register_modules', $this );

		$this->boot_enabled_modules();
	}

	/**
	 * Registers internal PulseInspector REST API routes under pulseinspector/v1.
	 *
	 * @return void
	 */
	public function register_rest_routes(): void {
		$controller = new \PulseInspector\Admin\RestController( $this );
		$controller->register_routes();
	}

	/**
	 * Registers a module class name under a slug without loading the file.
	 *
	 * @param string $slug       Unique module slug.
	 * @param string $class_name Fully qualified class name implementing ModuleInterface.
	 * @return void
	 */
	public function register_module( string $slug, string $class_name ): void {
		$clean_slug = sanitize_key( $slug );

		if ( '' === $clean_slug || '' === $class_name ) {
			return;
		}

		$this->module_registry[ $clean_slug ] = $class_name;
	}

	/**
	 * Instantiates and boots only modules explicitly enabled in pulseinspector_settings.
	 *
	 * @return void
	 */
	private function boot_enabled_modules(): void {
		foreach ( $this->module_registry as $slug => $class_name ) {
			if ( ! self::is_module_enabled( $slug ) ) {
				continue;
			}

			if ( ! class_exists( $class_name ) ) {
				continue;
			}

			$module = new $class_name();
			if ( ! ( $module instanceof ModuleInterface ) ) {
				continue;
			}

			$this->active_modules[ $slug ] = $module;
			$module->boot( $this );
		}
	}

	/**
	 * Returns merged plugin settings from the single pulseinspector_settings option.
	 *
	 * @return array<string, mixed>
	 */
	public static function get_settings(): array {
		$defaults = Activator::get_default_settings();
		$stored   = get_option( Activator::OPTION_SETTINGS, array() );

		if ( ! is_array( $stored ) ) {
			return $defaults;
		}

		$settings = array_merge( $defaults, $stored );

		$default_modules = isset( $defaults['modules'] ) && is_array( $defaults['modules'] ) ? $defaults['modules'] : array();
		$stored_modules  = isset( $stored['modules'] ) && is_array( $stored['modules'] ) ? $stored['modules'] : array();
		$default_shield  = isset( $defaults['shield'] ) && is_array( $defaults['shield'] ) ? $defaults['shield'] : array();
		$stored_shield   = isset( $stored['shield'] ) && is_array( $stored['shield'] ) ? $stored['shield'] : array();
		$default_radar     = isset( $defaults['radar'] ) && is_array( $defaults['radar'] ) ? $defaults['radar'] : array();
		$stored_radar      = isset( $stored['radar'] ) && is_array( $stored['radar'] ) ? $stored['radar'] : array();
		$default_integrity = isset( $defaults['integrity'] ) && is_array( $defaults['integrity'] ) ? $defaults['integrity'] : array();
		$stored_integrity  = isset( $stored['integrity'] ) && is_array( $stored['integrity'] ) ? $stored['integrity'] : array();

		$settings['modules']               = array_merge( $default_modules, $stored_modules );
		$settings['shield']                = array_merge( $default_shield, $stored_shield );
		$settings['radar']                 = array_merge( $default_radar, $stored_radar );
		$settings['integrity']             = array_merge( $default_integrity, $stored_integrity );
		$settings['telemetry_opt_in']      = ! empty( $settings['telemetry_opt_in'] );
		$settings['server_stack_override'] = Environment::sanitize_stack_override(
			isset( $settings['server_stack_override'] ) && is_string( $settings['server_stack_override'] )
				? $settings['server_stack_override']
				: 'auto'
		);
		$settings['ui_language']           = I18n::sanitize_language(
			isset( $settings['ui_language'] ) && is_string( $settings['ui_language'] )
				? $settings['ui_language']
				: 'auto'
		);

		return $settings;
	}

	/**
	 * Persists a full merged settings array into pulseinspector_settings.
	 *
	 * @param array<string, mixed> $settings Updated settings array.
	 * @return void
	 */
	public static function save_settings( array $settings ): void {
		$merged = array_merge( Activator::get_default_settings(), $settings );
		update_option( Activator::OPTION_SETTINGS, $merged, true );
	}

	/**
	 * Updates the manual server stack override inside pulseinspector_settings.
	 *
	 * @param string $stack Allowlisted server stack key ('auto' or specific stack).
	 * @return string Saved sanitized stack key.
	 */
	public static function set_server_stack_override( string $stack ): string {
		$clean    = Environment::sanitize_stack_override( $stack );
		$settings = self::get_settings();

		$settings['server_stack_override'] = $clean;
		self::save_settings( $settings );

		return $clean;
	}

	/**
	 * Updates the UI language preference inside pulseinspector_settings.
	 *
	 * @param string $language Allowlisted language code ('auto', 'en_US', 'ru_RU', 'uk').
	 * @return string Saved sanitized language key.
	 */
	public static function set_ui_language( string $language ): string {
		$clean    = I18n::sanitize_language( $language );
		$settings = self::get_settings();

		$settings['ui_language'] = $clean;
		self::save_settings( $settings );

		return $clean;
	}

	/**
	 * Checks whether a module is enabled in pulseinspector_settings.
	 * Telemetry requires explicit telemetry_opt_in = true as well.
	 *
	 * @param string $slug Module slug.
	 * @return bool
	 */
	public static function is_module_enabled( string $slug ): bool {
		$clean_slug = sanitize_key( $slug );
		$settings   = self::get_settings();

		if ( 'telemetry' === $clean_slug && empty( $settings['telemetry_opt_in'] ) ) {
			return false;
		}

		return ! empty( $settings['modules'][ $clean_slug ] );
	}

	/**
	 * Returns the Environment service.
	 *
	 * @return Environment
	 */
	public function get_environment(): Environment {
		if ( null === $this->environment ) {
			$this->environment = new Environment();
		}

		return $this->environment;
	}

	/**
	 * Returns the Logger service.
	 *
	 * @return Logger
	 */
	public function get_logger(): Logger {
		if ( null === $this->logger ) {
			$this->logger = new Logger();
		}

		return $this->logger;
	}

	/**
	 * Returns the SafeRollback service.
	 *
	 * @return SafeRollback
	 */
	public function get_safe_rollback(): SafeRollback {
		if ( null === $this->safe_rollback ) {
			$this->safe_rollback = new SafeRollback( $this->get_logger() );
		}

		return $this->safe_rollback;
	}

	/**
	 * Returns currently registered module slugs and class names.
	 *
	 * @return array<string, string>
	 */
	public function get_registered_modules(): array {
		return $this->module_registry;
	}

	/**
	 * Returns booted active module instances.
	 *
	 * @return array<string, ModuleInterface>
	 */
	public function get_active_modules(): array {
		return $this->active_modules;
	}
}
