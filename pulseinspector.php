<?php
/**
 * Plugin Name:       PulseInspector
 * Description:       Lightweight modular security, .htaccess Safe Rollback, and shared-hosting diagnostics for WordPress.
 * Version:           1.0.0
 * Requires at least: 6.2
 * Requires PHP:      7.4
 * Author:            dadx10091
 * License:           GPLv2 or later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       pulseinspector
 * Domain Path:       /languages
 *
 * @package PulseInspector
 */

defined( 'ABSPATH' ) || exit;

define( 'PULSEINSPECTOR_VERSION', '1.0.0' );
define( 'PULSEINSPECTOR_DB_VERSION', '1.1.0' );
define( 'PULSEINSPECTOR_MIN_PHP', '7.4' );
define( 'PULSEINSPECTOR_MIN_WP', '6.2' );
define( 'PULSEINSPECTOR_FILE', __FILE__ );
define( 'PULSEINSPECTOR_PATH', plugin_dir_path( __FILE__ ) );
define( 'PULSEINSPECTOR_URL', plugin_dir_url( __FILE__ ) );
define( 'PULSEINSPECTOR_BASENAME', plugin_basename( __FILE__ ) );

/**
 * Checks whether the current PHP and WordPress versions meet PulseInspector requirements.
 *
 * @return bool
 */
function pulseinspector_meets_requirements() {
	global $wp_version;

	$php_ok = version_compare( PHP_VERSION, PULSEINSPECTOR_MIN_PHP, '>=' );
	$wp_ok  = is_string( $wp_version ) && version_compare( $wp_version, PULSEINSPECTOR_MIN_WP, '>=' );

	return $php_ok && $wp_ok;
}

/**
 * Displays an admin notice when PHP or WordPress versions are below minimum requirements.
 *
 * @return void
 */
function pulseinspector_requirements_notice() {
	if ( ! current_user_can( 'manage_options' ) ) {
		return;
	}

	$message = sprintf(
		/* translators: 1: Minimum required PHP version, 2: Minimum required WordPress version. */
		__( 'PulseInspector requires PHP %1$s or higher and WordPress %2$s or higher.', 'pulseinspector' ),
		PULSEINSPECTOR_MIN_PHP,
		PULSEINSPECTOR_MIN_WP
	);

	printf(
		'<div class="notice notice-error"><p>%s</p></div>',
		esc_html( $message )
	);
}

if ( ! pulseinspector_meets_requirements() ) {
	add_action( 'admin_notices', 'pulseinspector_requirements_notice' );
	return;
}

require_once PULSEINSPECTOR_PATH . 'includes/Core/Autoloader.php';

\PulseInspector\Core\Autoloader::register( PULSEINSPECTOR_PATH . 'includes' );

register_activation_hook( __FILE__, array( \PulseInspector\Core\Activator::class, 'activate' ) );
register_deactivation_hook( __FILE__, array( \PulseInspector\Core\Deactivator::class, 'deactivate' ) );

/**
 * Boots the PulseInspector core plugin container.
 *
 * @return void
 */
function pulseinspector_boot() {
	\PulseInspector\Core\Plugin::instance()->boot();
}

add_action( 'plugins_loaded', 'pulseinspector_boot' );
