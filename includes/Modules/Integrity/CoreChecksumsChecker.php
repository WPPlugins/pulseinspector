<?php
/**
 * WordPress Core Checksums verification against the official WordPress.org API.
 * Gracefully handles unavailable API responses or dev/unlisted WP versions without breaking scans.
 *
 * @package PulseInspector\Modules\Integrity
 */

namespace PulseInspector\Modules\Integrity;

defined( 'ABSPATH' ) || exit;

/**
 * Class CoreChecksumsChecker
 */
final class CoreChecksumsChecker {

	/**
	 * Transient prefix for cached WordPress.org checksums.
	 *
	 * @var string
	 */
	private const TRANSIENT_PREFIX = 'pulseinspector_core_checksums_';

	/**
	 * Cache TTL in seconds for valid checksum maps (12 hours).
	 *
	 * @var int
	 */
	private const CACHE_TTL_VALID = 43200;

	/**
	 * Cache TTL in seconds when the API reports an unlisted/unsupported version (1 hour).
	 *
	 * @var int
	 */
	private const CACHE_TTL_UNSUPPORTED = 3600;

	/**
	 * HTTP timeout in seconds for the WordPress.org checksums API.
	 *
	 * @var int
	 */
	private const HTTP_TIMEOUT = 10;

	/**
	 * Wall-clock time budget in seconds for hashing core files on shared hosting.
	 *
	 * @var float
	 */
	private const TIME_BUDGET_SECONDS = 8.0;

	/**
	 * Maximum number of modified or missing paths stored in the report.
	 *
	 * @var int
	 */
	private const MAX_REPORTED_FILES = 50;

	/**
	 * Optional root files that administrators commonly delete for hardening (do not flag as missing).
	 *
	 * @var array<int, string>
	 */
	private const OPTIONAL_ROOT_FILES = array(
		'readme.html',
		'license.txt',
		'wp-config-sample.php',
	);

	/**
	 * Verifies WordPress core files against official WordPress.org MD5 checksums.
	 *
	 * @param bool $force_refresh Whether to bypass the cached API response.
	 * @return array<string, mixed>
	 */
	public function check( bool $force_refresh = false ): array {
		$wp_version  = (string) get_bloginfo( 'version' );
		$locale      = $this->detect_core_package_locale();
		$site_locale = (string) get_locale();
		$now         = time();

		// Clean up legacy cache entry keyed by site get_locale() when core package locale differs.
		if ( '' !== $site_locale && $site_locale !== $locale ) {
			delete_transient( self::TRANSIENT_PREFIX . md5( $wp_version . '|' . $site_locale ) );
		}

		$api_result = $this->fetch_checksums( $wp_version, $locale, $force_refresh );
		if ( ! $api_result['available'] ) {
			return array(
				'status'         => 'unavailable',
				'reason'         => (string) $api_result['reason'],
				'wp_version'     => $wp_version,
				'locale'         => $locale,
				'checked_count'  => 0,
				'modified_files' => array(),
				'missing_files'  => array(),
				'modified_total' => 0,
				'missing_total'  => 0,
				'truncated'      => false,
				'checked_at'     => $now,
			);
		}

		$real_abspath = realpath( ABSPATH );
		if ( false === $real_abspath || ! is_dir( $real_abspath ) ) {
			return array(
				'status'         => 'unavailable',
				'reason'         => 'invalid_abspath',
				'wp_version'     => $wp_version,
				'locale'         => $locale,
				'checked_count'  => 0,
				'modified_files' => array(),
				'missing_files'  => array(),
				'modified_total' => 0,
				'missing_total'  => 0,
				'truncated'      => false,
				'checked_at'     => $now,
			);
		}

		$normalized_root = rtrim( str_replace( '\\', '/', $real_abspath ), '/' ) . '/';
		$checksums       = $api_result['checksums'];
		$start_time      = microtime( true );
		$checked_count   = 0;
		$modified_files  = array();
		$missing_files   = array();
		$modified_total  = 0;
		$missing_total   = 0;
		$truncated       = false;

		foreach ( $checksums as $rel_path => $expected_md5 ) {
			if ( ( microtime( true ) - $start_time ) >= self::TIME_BUDGET_SECONDS ) {
				$truncated = true;
				break;
			}

			if ( ! is_string( $rel_path ) || ! is_string( $expected_md5 ) ) {
				continue;
			}

			$clean_rel = ltrim( str_replace( '\\', '/', $rel_path ), '/' );
			if ( '' === $clean_rel || false !== strpos( $clean_rel, '..' ) || false !== strpos( $clean_rel, "\0" ) ) {
				continue;
			}

			// Skip wp-content/ bundled themes/plugins which are legitimately removed or updated independently.
			if ( 0 === strpos( $clean_rel, 'wp-content/' ) ) {
				continue;
			}

			$full_path = $real_abspath . DIRECTORY_SEPARATOR . str_replace( '/', DIRECTORY_SEPARATOR, $clean_rel );
			if ( ! is_file( $full_path ) ) {
				if ( in_array( $clean_rel, self::OPTIONAL_ROOT_FILES, true ) ) {
					continue;
				}
				++$missing_total;
				if ( count( $missing_files ) < self::MAX_REPORTED_FILES ) {
					$missing_files[] = $clean_rel;
				}
				continue;
			}

			$real_file = realpath( $full_path );
			if ( false === $real_file ) {
				continue;
			}

			$normalized_file = str_replace( '\\', '/', $real_file );
			if ( 0 !== strpos( $normalized_file, $normalized_root ) ) {
				// Prevent symlink traversal outside ABSPATH.
				continue;
			}

			$actual_md5 = md5_file( $real_file );
			++$checked_count;

			if ( false === $actual_md5 || ! hash_equals( strtolower( $expected_md5 ), strtolower( $actual_md5 ) ) ) {
				++$modified_total;
				if ( count( $modified_files ) < self::MAX_REPORTED_FILES ) {
					$modified_files[] = $clean_rel;
				}
			}
		}

		$status = 'ok';
		if ( $modified_total > 0 || $missing_total > 0 ) {
			$status = 'err';
		} elseif ( $truncated ) {
			$status = 'warn';
		}

		return array(
			'status'         => $status,
			'reason'         => 'ok',
			'wp_version'     => $wp_version,
			'locale'         => $locale,
			'checked_count'  => $checked_count,
			'modified_files' => $modified_files,
			'missing_files'  => $missing_files,
			'modified_total' => $modified_total,
			'missing_total'  => $missing_total,
			'truncated'      => $truncated,
			'checked_at'     => $now,
		);
	}

	/**
	 * Detects the actual WordPress core distribution package locale via $wp_local_package
	 * from ABSPATH . WPINC . '/version.php' (matching WordPress Core and WP-CLI behavior).
	 * Falls back to 'en_US' when $wp_local_package is unset or empty.
	 *
	 * @return string
	 */
	public function detect_core_package_locale(): string {
		$real_abspath = realpath( ABSPATH );
		if ( false !== $real_abspath ) {
			$wpinc        = defined( 'WPINC' ) ? (string) WPINC : 'wp-includes';
			$candidate    = $real_abspath . DIRECTORY_SEPARATOR . $wpinc . DIRECTORY_SEPARATOR . 'version.php';
			$version_file = realpath( $candidate );
			$norm_root    = rtrim( str_replace( '\\', '/', $real_abspath ), '/' ) . '/';

			if ( false !== $version_file && is_file( $version_file ) ) {
				$norm_file = str_replace( '\\', '/', $version_file );
				if ( 0 === strpos( $norm_file, $norm_root ) ) {
					$wp_local_package = null;
					include $version_file;
					if ( is_string( $wp_local_package ) && '' !== trim( $wp_local_package ) ) {
						return sanitize_text_field( trim( $wp_local_package ) );
					}
				}
			}
		}

		if ( isset( $GLOBALS['wp_local_package'] ) && is_string( $GLOBALS['wp_local_package'] ) && '' !== trim( $GLOBALS['wp_local_package'] ) ) {
			return sanitize_text_field( trim( $GLOBALS['wp_local_package'] ) );
		}

		return 'en_US';
	}

	/**
	 * Fetches and caches checksums from api.wordpress.org/core/checksums/1.0/.
	 *
	 * @param string $wp_version    Installed WordPress version.
	 * @param string $locale        Core distribution package locale (e.g., en_US).
	 * @param bool   $force_refresh Whether to ignore cached value.
	 * @return array<string, mixed>
	 */
	private function fetch_checksums( string $wp_version, string $locale, bool $force_refresh ): array {
		$transient_key = self::TRANSIENT_PREFIX . md5( 'pkg|' . $wp_version . '|' . $locale );

		if ( ! $force_refresh ) {
			$cached = get_transient( $transient_key );
			if ( is_array( $cached ) && isset( $cached['available'] ) ) {
				return $cached;
			}
		}

		$url = add_query_arg(
			array(
				'version' => $wp_version,
				'locale'  => $locale,
			),
			'https://api.wordpress.org/core/checksums/1.0/'
		);

		$response = wp_remote_get(
			$url,
			array(
				'timeout'     => self::HTTP_TIMEOUT,
				'redirection' => 2,
				'sslverify'   => true,
				'user-agent'  => 'PulseInspector/' . PULSEINSPECTOR_VERSION . '; WordPress/' . $wp_version,
			)
		);

		if ( is_wp_error( $response ) ) {
			return array(
				'available' => false,
				'reason'    => 'api_unreachable',
				'checksums' => array(),
			);
		}

		$http_code = (int) wp_remote_retrieve_response_code( $response );
		if ( 200 !== $http_code ) {
			return array(
				'available' => false,
				'reason'    => 'api_http_error',
				'checksums' => array(),
			);
		}

		$body = wp_remote_retrieve_body( $response );
		$data = json_decode( (string) $body, true );

		if ( ! is_array( $data ) || ! array_key_exists( 'checksums', $data ) ) {
			return array(
				'available' => false,
				'reason'    => 'invalid_api_response',
				'checksums' => array(),
			);
		}

		// Official API returns {"checksums": false} for dev/unlisted versions or unsupported locales.
		if ( ! is_array( $data['checksums'] ) || empty( $data['checksums'] ) ) {
			$unsupported = array(
				'available' => false,
				'reason'    => 'unsupported_version',
				'checksums' => array(),
			);
			set_transient( $transient_key, $unsupported, self::CACHE_TTL_UNSUPPORTED );
			return $unsupported;
		}

		$valid = array(
			'available' => true,
			'reason'    => 'ok',
			'checksums' => $data['checksums'],
		);
		set_transient( $transient_key, $valid, self::CACHE_TTL_VALID );

		return $valid;
	}
}
