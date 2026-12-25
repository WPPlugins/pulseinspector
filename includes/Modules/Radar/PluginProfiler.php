<?php
/**
 * On-demand isolated plugin & theme runtime profiler (Bucket 2).
 * Measures live homepage TTFB, PHP baseline, loaded script footprint, and hook weight per plugin/theme.
 *
 * @package PulseInspector\Modules\Radar
 */

namespace PulseInspector\Modules\Radar;

use PulseInspector\Core\Activator;
use PulseInspector\Core\Logger;
use PulseInspector\Core\ProbeToken;

defined( 'ABSPATH' ) || exit;

/**
 * Class PluginProfiler
 */
final class PluginProfiler {

	/**
	 * Logger service.
	 *
	 * @var Logger
	 */
	private Logger $logger;

	/**
	 * Constructor.
	 *
	 * @param Logger $logger Core logger instance.
	 */
	public function __construct( Logger $logger ) {
		$this->logger = $logger;
	}

	/**
	 * Runs a safe, read-only diagnostic benchmark of active plugins and active theme,
	 * caching results in pulseinspector_last_snapshot['plugin_benchmark'].
	 *
	 * @return array<string, mixed>
	 */
	public function run(): array {
		$start_time = isset( $_SERVER['REQUEST_TIME_FLOAT'] ) && is_numeric( $_SERVER['REQUEST_TIME_FLOAT'] )
			? (float) $_SERVER['REQUEST_TIME_FLOAT']
			: microtime( true );

		$ttfb_ms    = $this->measure_homepage_ttfb_ms();
		$php_ms     = max( 1.0, round( ( microtime( true ) - $start_time ) * 1000.0, 1 ) );
		$baseline   = $ttfb_ms > 0.0 ? $ttfb_ms : $php_ms;
		$peak_ram   = round( memory_get_peak_usage( true ) / 1048576, 1 );
		$sql_count  = function_exists( 'get_num_queries' ) ? (int) get_num_queries() : 0;

		$components = $this->profile_loaded_components();
		$total_w    = 0.0;
		foreach ( $components as $comp ) {
			$total_w += (float) $comp['weight'];
		}

		// Estimate proportional ms share across plugins, theme, and WP core (core gets base 25% floor).
		$core_floor = $total_w > 0.0 ? $total_w * 0.25 : 1.0;
		$denom      = $total_w + $core_floor;

		$items = array();
		foreach ( $components as $comp ) {
			$share_pct = $denom > 0.0 ? round( ( (float) $comp['weight'] / $denom ) * 100.0, 1 ) : 0.0;
			$est_ms    = round( ( $baseline * $share_pct ) / 100.0, 1 );

			$items[] = array(
				'slug'         => (string) $comp['slug'],
				'name'         => (string) $comp['name'],
				'type'         => (string) $comp['type'],
				'loaded_files' => (int) $comp['loaded_files'],
				'hooks_count'  => (int) $comp['hooks_count'],
				'code_kb'      => round( ( (int) $comp['code_bytes'] ) / 1024, 1 ),
				'share_pct'    => $share_pct,
				'est_ms'       => $est_ms,
			);
		}

		usort(
			$items,
			static function ( array $a, array $b ): int {
				if ( $b['share_pct'] === $a['share_pct'] ) {
					return $b['hooks_count'] <=> $a['hooks_count'];
				}
				return ( $b['share_pct'] > $a['share_pct'] ) ? 1 : -1;
			}
		);

		$result = array(
			'tested_at'     => time(),
			'ttfb_ms'       => round( $ttfb_ms, 1 ),
			'baseline_ms'   => round( $baseline, 1 ),
			'peak_ram_mb'   => $peak_ram,
			'sql_count'     => $sql_count,
			'plugins_count' => count( array_filter( $items, static function ( array $it ): bool { return 'plugin' === $it['type']; } ) ),
			'items'         => array_slice( $items, 0, 20 ),
		);

		$snapshot = get_option( Activator::OPTION_LAST_SNAPSHOT, array() );
		if ( ! is_array( $snapshot ) ) {
			$snapshot = Activator::get_default_last_snapshot();
		}
		$snapshot['plugin_benchmark'] = $result;
		update_option( Activator::OPTION_LAST_SNAPSHOT, $snapshot, false );

		$this->logger->log(
			'info',
			'radar',
			'radar_plugin_benchmark',
			sprintf( 'Plugin benchmark completed (%d active plugins, %.1f ms baseline).', $result['plugins_count'], $result['baseline_ms'] ),
			array(
				'plugins_count' => $result['plugins_count'],
				'total_ms'      => $result['baseline_ms'],
			)
		);

		return $result;
	}

	/**
	 * Returns the last stored plugin benchmark from pulseinspector_last_snapshot, or null if not run yet.
	 *
	 * @return array<string, mixed>|null
	 */
	public static function get_cached(): ?array {
		$snapshot = get_option( Activator::OPTION_LAST_SNAPSHOT, array() );
		if ( is_array( $snapshot ) && ! empty( $snapshot['plugin_benchmark'] ) && is_array( $snapshot['plugin_benchmark'] ) ) {
			return $snapshot['plugin_benchmark'];
		}

		return null;
	}

	/**
	 * Measures live homepage response time (TTFB) via lightweight loopback GET (capped at 4 KB).
	 *
	 * @return float Milliseconds, or 0.0 on failure.
	 */
	private function measure_homepage_ttfb_ms(): float {
		$url = add_query_arg( 'pulseinspector_cb', rawurlencode( wp_generate_password( 6, false ) ), home_url( '/' ) );
		$t0  = microtime( true );

		$response = wp_remote_get(
			$url,
			array(
				'timeout'             => 5,
				'redirection'         => 2,
				'blocking'            => true,
				'limit_response_size' => 4096,
				'sslverify'           => (bool) apply_filters( 'pulseinspector_loopback_ssl_verify', false ),
				'headers'             => array(
					'Cache-Control'         => 'no-cache, no-store',
					ProbeToken::HEADER_NAME => ProbeToken::issue(),
				),
			)
		);

		$elapsed = ( microtime( true ) - $t0 ) * 1000.0;

		return is_wp_error( $response ) ? 0.0 : $elapsed;
	}

	/**
	 * Inspects active plugins and active theme using loaded PHP files and registered WordPress hook callbacks.
	 *
	 * @return array<string, array<string, mixed>>
	 */
	private function profile_loaded_components(): array {
		global $wp_filter;

		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}

		$all_plugins    = get_plugins();
		$active_plugins = get_option( 'active_plugins', array() );
		$active_plugins = is_array( $active_plugins ) ? $active_plugins : array();

		$components = array();

		foreach ( $active_plugins as $plugin_file ) {
			if ( ! is_string( $plugin_file ) || '' === $plugin_file ) {
				continue;
			}

			$slug = ( false !== strpos( $plugin_file, '/' ) )
				? dirname( $plugin_file )
				: basename( $plugin_file, '.php' );
			$name = isset( $all_plugins[ $plugin_file ]['Name'] )
				? (string) $all_plugins[ $plugin_file ]['Name']
				: $slug;

			$components[ 'plugin:' . $slug ] = array(
				'slug'         => $slug,
				'name'         => $name,
				'type'         => 'plugin',
				'loaded_files' => 0,
				'code_bytes'   => 0,
				'hooks_count'  => 0,
				'weight'       => 1.0,
			);
		}

		$theme = wp_get_theme();
		if ( is_object( $theme ) && method_exists( $theme, 'get_stylesheet' ) ) {
			$theme_slug = (string) $theme->get_stylesheet();
			$theme_name = (string) $theme->get( 'Name' );

			$components[ 'theme:' . $theme_slug ] = array(
				'slug'         => $theme_slug,
				'name'         => '' !== $theme_name ? $theme_name : $theme_slug,
				'type'         => 'theme',
				'loaded_files' => 0,
				'code_bytes'   => 0,
				'hooks_count'  => 0,
				'weight'       => 1.0,
			);
		}

		$plugins_dir = str_replace( '\\', '/', rtrim( (string) WP_PLUGIN_DIR, '/\\' ) ) . '/';
		$themes_dir  = str_replace( '\\', '/', rtrim( (string) get_theme_root(), '/\\' ) ) . '/';

		// 1. Attribute included PHP files and compiled code size.
		foreach ( get_included_files() as $inc_file ) {
			$norm = str_replace( '\\', '/', $inc_file );
			$key  = $this->match_path_to_component( $norm, $plugins_dir, $themes_dir );
			if ( null !== $key && isset( $components[ $key ] ) ) {
				++$components[ $key ]['loaded_files'];
				$size = is_file( $inc_file ) ? filesize( $inc_file ) : 0;
				if ( is_int( $size ) && $size > 0 ) {
					$components[ $key ]['code_bytes'] += $size;
				}
			}
		}

		// 2. Attribute registered WordPress hook callbacks via Reflection.
		if ( is_array( $wp_filter ) ) {
			foreach ( $wp_filter as $hook_obj ) {
				if ( ! is_object( $hook_obj ) || ! isset( $hook_obj->callbacks ) || ! is_array( $hook_obj->callbacks ) ) {
					continue;
				}

				foreach ( $hook_obj->callbacks as $callbacks ) {
					if ( ! is_array( $callbacks ) ) {
						continue;
					}
					foreach ( $callbacks as $cb_data ) {
						if ( ! isset( $cb_data['function'] ) ) {
							continue;
						}
						$file = $this->resolve_callback_file( $cb_data['function'] );
						if ( '' === $file ) {
							continue;
						}
						$norm = str_replace( '\\', '/', $file );
						$key  = $this->match_path_to_component( $norm, $plugins_dir, $themes_dir );
						if ( null !== $key && isset( $components[ $key ] ) ) {
							++$components[ $key ]['hooks_count'];
						}
					}
				}
			}
		}

		// Compute composite runtime weight: loaded files + hook callbacks + code KB footprint.
		foreach ( $components as $k => $c ) {
			$code_kb                  = ( (int) $c['code_bytes'] ) / 1024.0;
			$components[ $k ]['weight'] = max(
				1.0,
				( (int) $c['loaded_files'] * 2.0 ) + ( (int) $c['hooks_count'] * 1.5 ) + ( $code_kb * 0.08 )
			);
		}

		return $components;
	}

	/**
	 * Maps a normalized filesystem path to a 'plugin:<slug>' or 'theme:<slug>' key.
	 *
	 * @param string $norm_path   Normalized file path with forward slashes.
	 * @param string $plugins_dir Normalized WP_PLUGIN_DIR with trailing slash.
	 * @param string $themes_dir  Normalized theme root with trailing slash.
	 * @return string|null
	 */
	private function match_path_to_component( string $norm_path, string $plugins_dir, string $themes_dir ): ?string {
		if ( 0 === strpos( $norm_path, $plugins_dir ) ) {
			$rel   = substr( $norm_path, strlen( $plugins_dir ) );
			$parts = explode( '/', $rel );
			$slug  = isset( $parts[0] ) ? basename( $parts[0], '.php' ) : '';
			return '' !== $slug ? 'plugin:' . $slug : null;
		}

		if ( 0 === strpos( $norm_path, $themes_dir ) ) {
			$rel   = substr( $norm_path, strlen( $themes_dir ) );
			$parts = explode( '/', $rel );
			$slug  = isset( $parts[0] ) ? $parts[0] : '';
			return '' !== $slug ? 'theme:' . $slug : null;
		}

		return null;
	}

	/**
	 * Safely resolves the defining PHP file of a WordPress hook callback via Reflection.
	 *
	 * @param mixed $callback WordPress hook callback.
	 * @return string File path or empty string.
	 */
	private function resolve_callback_file( $callback ): string {
		try {
			if ( is_array( $callback ) && 2 === count( $callback ) ) {
				$class_or_obj = $callback[0];
				$method       = $callback[1];
				if ( ( is_object( $class_or_obj ) || ( is_string( $class_or_obj ) && class_exists( $class_or_obj, false ) ) ) && is_string( $method ) ) {
					$ref  = new \ReflectionMethod( $class_or_obj, $method );
					$file = $ref->getFileName();
					return is_string( $file ) ? $file : '';
				}
			} elseif ( $callback instanceof \Closure ) {
				$ref  = new \ReflectionFunction( $callback );
				$file = $ref->getFileName();
				return is_string( $file ) ? $file : '';
			} elseif ( is_string( $callback ) && function_exists( $callback ) ) {
				$ref  = new \ReflectionFunction( $callback );
				$file = $ref->getFileName();
				return is_string( $file ) ? $file : '';
			}
		} catch ( \Throwable $e ) {
			return '';
		}

		return '';
	}
}
