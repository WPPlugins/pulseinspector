<?php
/**
 * Lightweight PSR-4 Autoloader for the PulseInspector namespace.
 *
 * @package PulseInspector\Core
 */

namespace PulseInspector\Core;

defined( 'ABSPATH' ) || exit;

/**
 * Class Autoloader
 */
final class Autoloader {

	/**
	 * Namespace prefix handled by this autoloader.
	 *
	 * @var string
	 */
	private const PREFIX = 'PulseInspector\\';

	/**
	 * Whether the autoloader has been registered.
	 *
	 * @var bool
	 */
	private static bool $registered = false;

	/**
	 * Resolved base directory for the PulseInspector namespace.
	 *
	 * @var string
	 */
	private static string $base_dir = '';

	/**
	 * Registers the PSR-4 autoloader.
	 *
	 * @param string $base_dir Base directory corresponding to the PulseInspector\ namespace.
	 * @return void
	 */
	public static function register( string $base_dir ): void {
		if ( self::$registered ) {
			return;
		}

		$resolved = realpath( $base_dir );
		if ( false === $resolved || ! is_dir( $resolved ) ) {
			return;
		}

		self::$base_dir = rtrim( $resolved, '/\\' ) . DIRECTORY_SEPARATOR;

		spl_autoload_register( array( __CLASS__, 'autoload' ) );
		self::$registered = true;
	}

	/**
	 * Loads a class file for the PulseInspector\ namespace.
	 *
	 * @param string $class Fully qualified class name.
	 * @return void
	 */
	public static function autoload( string $class ): void {
		$prefix_len = strlen( self::PREFIX );

		if ( 0 !== strncmp( self::PREFIX, $class, $prefix_len ) ) {
			return;
		}

		$relative_class = substr( $class, $prefix_len );
		if ( '' === $relative_class || 1 !== preg_match( '/^[A-Za-z0-9_\\\\]+$/', $relative_class ) ) {
			return;
		}

		$relative_path = str_replace( '\\', DIRECTORY_SEPARATOR, $relative_class ) . '.php';
		$candidate     = self::$base_dir . $relative_path;

		if ( ! is_file( $candidate ) ) {
			return;
		}

		$real_file = realpath( $candidate );
		if ( false === $real_file || 0 !== strpos( $real_file, self::$base_dir ) ) {
			return;
		}

		require_once $real_file;
	}
}
