<?php
/**
 * Unified contract for PulseInspector feature modules.
 *
 * @package PulseInspector\Core
 */

namespace PulseInspector\Core;

defined( 'ABSPATH' ) || exit;

/**
 * Interface ModuleInterface
 */
interface ModuleInterface {

	/**
	 * Returns the unique module slug (e.g., 'shield', 'radar', 'integrity', 'telemetry').
	 *
	 * @return string
	 */
	public function get_slug(): string;

	/**
	 * Returns the human-readable module name.
	 *
	 * @return string
	 */
	public function get_name(): string;

	/**
	 * Indicates whether the module should be enabled by default on fresh installs.
	 *
	 * @return bool
	 */
	public function is_default_enabled(): bool;

	/**
	 * Boots the module and registers its WordPress hooks.
	 * Only invoked when the module is explicitly enabled in pulseinspector_settings.
	 *
	 * @param Plugin $plugin Core plugin container instance.
	 * @return void
	 */
	public function boot( Plugin $plugin ): void;
}
