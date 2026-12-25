<?php
/**
 * Hosting environment detector, static asset probe, and server acceleration auditor.
 *
 * @package PulseInspector\Core
 */

namespace PulseInspector\Core;

defined( 'ABSPATH' ) || exit;

/**
 * Class Environment
 */
final class Environment {

	/**
	 * Object cache group for environment audit queries.
	 *
	 * @var string
	 */
	private const CACHE_GROUP = 'pulseinspector_env';

	/**
	 * Timeout in seconds for lightweight active loopback/static probes.
	 *
	 * @var int
	 */
	private const PROBE_TIMEOUT = 4;

	/**
	 * Allowlisted server stack keys.
	 *
	 * @var array<int, string>
	 */
	private const ALLOWED_STACKS = array(
		'auto',
		'nginx_apache',
		'nginx_openlitespeed',
		'apache',
		'openlitespeed',
		'pure_nginx',
	);

	/**
	 * Per-request cached environment report.
	 *
	 * @var array<string, mixed>|null
	 */
	private ?array $cached_report = null;

	/**
	 * Returns allowlisted server stack options for settings UI.
	 *
	 * @return array<string, string>
	 */
	public static function get_stack_options(): array {
		return array(
			'auto'                => __( 'Auto-detect (Recommended)', 'pulseinspector' ),
			'nginx_apache'        => 'Nginx (Reverse Proxy) + Apache',
			'nginx_openlitespeed' => 'Nginx + OpenLiteSpeed',
			'apache'              => 'Apache',
			'openlitespeed'       => 'OpenLiteSpeed',
			'pure_nginx'          => 'Pure Nginx',
		);
	}

	/**
	 * Sanitizes a manual server stack override against the allowlist.
	 *
	 * @param string $stack Raw stack key.
	 * @return string Valid stack key ('auto' on unknown input).
	 */
	public static function sanitize_stack_override( string $stack ): string {
		$clean = sanitize_key( $stack );

		if ( in_array( $clean, self::ALLOWED_STACKS, true ) ) {
			return $clean;
		}

		return 'auto';
	}

	/**
	 * Returns the human-readable label for a stack key.
	 *
	 * @param string $stack Stack key.
	 * @return string
	 */
	public static function get_stack_label( string $stack ): string {
		$map = array(
			'nginx_apache'        => 'Nginx (Reverse Proxy) + Apache',
			'nginx_openlitespeed' => 'Nginx + OpenLiteSpeed',
			'apache'              => 'Apache',
			'openlitespeed'       => 'OpenLiteSpeed',
			'pure_nginx'          => 'Pure Nginx',
			'iis'                 => 'Microsoft IIS',
			'caddy'               => 'Caddy',
			'cli'                 => 'CLI (WP-CLI / Shell)',
			'unknown'             => __( 'Unknown', 'pulseinspector' ),
		);

		return isset( $map[ $stack ] ) ? $map[ $stack ] : __( 'Unknown', 'pulseinspector' );
	}

	/**
	 * Indicates whether the given server stack supports Apache/LiteSpeed .htaccess files.
	 *
	 * @param string $stack Stack key.
	 * @return bool
	 */
	public static function stack_supports_htaccess( string $stack ): bool {
		return in_array(
			$stack,
			array( 'nginx_apache', 'nginx_openlitespeed', 'apache', 'openlitespeed' ),
			true
		);
	}

	/**
	 * Collects and returns the full environment diagnostic report.
	 * Uses stored active probe data from pulseinspector_last_snapshot (captures once if missing).
	 *
	 * @param bool $refresh Whether to bypass the in-memory cache.
	 * @return array<string, mixed>
	 */
	public function get_report( bool $refresh = false ): array {
		if ( ! $refresh && null !== $this->cached_report ) {
			return $this->cached_report;
		}

		$snapshot = get_option( Activator::OPTION_LAST_SNAPSHOT, array() );
		if ( ! is_array( $snapshot ) || empty( $snapshot['loopback_probe'] ) || empty( $snapshot['static_probe'] ) ) {
			$snapshot = $this->capture_snapshot();
		}

		$loopback_probe = isset( $snapshot['loopback_probe'] ) && is_array( $snapshot['loopback_probe'] )
			? $snapshot['loopback_probe']
			: array();
		$static_probe   = isset( $snapshot['static_probe'] ) && is_array( $snapshot['static_probe'] )
			? $snapshot['static_probe']
			: array();
		$stored_backend = isset( $snapshot['web_backend'] ) && is_string( $snapshot['web_backend'] )
			? $snapshot['web_backend']
			: '';

		$web_server  = $this->detect_web_server( $loopback_probe, $stored_backend );
		$woocommerce = $this->detect_woocommerce();
		$cloudflare  = $this->detect_cloudflare();

		$this->cached_report = array(
			'web_server'   => $web_server,
			'client_ip'    => $this->detect_client_ip(),
			'cloudflare'   => $cloudflare,
			'woocommerce'  => $woocommerce,
			'php'          => $this->detect_php_limits(),
			'wordpress'    => $this->detect_wordpress(),
			'htaccess'     => $this->detect_htaccess(),
			'static_probe' => $this->evaluate_static_probe( $static_probe, $web_server ),
			'speed_audit'  => $this->get_speed_audit( $woocommerce['active'], $loopback_probe, $refresh ),
			'snapshot_at'  => isset( $snapshot['captured_at'] ) ? (int) $snapshot['captured_at'] : 0,
		);

		return $this->cached_report;
	}

	/**
	 * Captures a fresh environment snapshot including active loopback and static asset probes,
	 * and saves it in pulseinspector_last_snapshot (non-autoloaded).
	 *
	 * @return array<string, mixed>
	 */
	public function capture_snapshot(): array {
		wp_cache_delete( 'db_engines', self::CACHE_GROUP );

		$previous       = get_option( Activator::OPTION_LAST_SNAPSHOT, array() );
		$stored_backend = is_array( $previous ) && isset( $previous['web_backend'] ) && is_string( $previous['web_backend'] )
			? $previous['web_backend']
			: '';

		$current_backend = $this->detect_backend_server();
		$web_backend     = ( 'cli' !== $current_backend && 'unknown' !== $current_backend )
			? $current_backend
			: $stored_backend;

		$loopback_probe = $this->probe_loopback_home();
		$static_probe   = $this->probe_static_assets();
		$web_server     = $this->detect_web_server( $loopback_probe, $web_backend );
		$cloudflare     = $this->detect_cloudflare();
		$woocommerce    = $this->detect_woocommerce();
		$php_limits     = $this->detect_php_limits();
		$wordpress      = $this->detect_wordpress();
		$htaccess       = $this->detect_htaccess();

		$snapshot = array(
			'captured_at'    => time(),
			'web_backend'    => $web_backend,
			'loopback_probe' => $loopback_probe,
			'static_probe'   => $static_probe,
			'environment'    => array(
				'web_server_type'    => $web_server['type'],
				'effective_stack'    => $web_server['effective_stack'],
				'supports_htaccess'  => $web_server['supports_htaccess'],
				'cloudflare'         => $cloudflare['detected'],
				'woocommerce_active' => $woocommerce['active'],
				'php_version'        => $php_limits['version'],
				'php_handler'        => $php_limits['handler_label'],
				'memory_limit'       => $php_limits['memory_limit'],
				'wp_version'         => $wordpress['version'],
				'db_version'         => $wordpress['db_version'],
				'htaccess_writable'  => $htaccess['writable'],
				'htaccess_sha256'    => $htaccess['sha256'],
			),
		);

		update_option( Activator::OPTION_LAST_SNAPSHOT, $snapshot, false );
		$this->cached_report = null;

		return $snapshot;
	}

	/**
	 * Detects the active web server stack using loopback headers, SERVER_SOFTWARE, and PHP_SAPI,
	 * then applies any manual override saved in pulseinspector_settings.
	 *
	 * @param array<string, mixed> $loopback_probe Cached loopback home probe data.
	 * @param string               $stored_backend Previously observed non-CLI backend server.
	 * @return array<string, mixed>
	 */
	public function detect_web_server( array $loopback_probe = array(), string $stored_backend = '' ): array {
		$software        = $this->get_server_var( 'SERVER_SOFTWARE' );
		$backend         = $this->detect_backend_server();
		$effective_back  = ( 'cli' === $backend && '' !== $stored_backend ) ? $stored_backend : $backend;
		$loopback_headers = isset( $loopback_probe['headers'] ) && is_array( $loopback_probe['headers'] )
			? $loopback_probe['headers']
			: array();

		$front_server = isset( $loopback_headers['server'] ) && is_string( $loopback_headers['server'] )
			? $loopback_headers['server']
			: '';
		$front_lower  = strtolower( $front_server );

		$front_is_nginx  = ( false !== strpos( $front_lower, 'nginx' ) );
		$front_is_ols    = ( false !== strpos( $front_lower, 'openlitespeed' ) || false !== strpos( $front_lower, 'litespeed' ) );
		$front_is_apache = ( false !== strpos( $front_lower, 'apache' ) );
		$has_lscache     = ! empty( $loopback_headers['x-litespeed-cache'] ) || ! empty( $loopback_headers['x-lscache'] );

		$detected_stack = 'unknown';

		if ( $front_is_nginx && 'apache' === $effective_back ) {
			$detected_stack = 'nginx_apache';
		} elseif ( $front_is_nginx && ( 'openlitespeed' === $effective_back || $has_lscache ) ) {
			$detected_stack = 'nginx_openlitespeed';
		} elseif ( 'apache' === $effective_back ) {
			$detected_stack = 'apache';
		} elseif ( 'openlitespeed' === $effective_back || $front_is_ols || $has_lscache ) {
			$detected_stack = 'openlitespeed';
		} elseif ( 'nginx' === $effective_back || $front_is_nginx ) {
			$detected_stack = 'pure_nginx';
		} elseif ( $front_is_apache ) {
			$detected_stack = 'apache';
		} elseif ( in_array( $effective_back, array( 'iis', 'caddy', 'cli' ), true ) ) {
			$detected_stack = $effective_back;
		}

		$settings       = Plugin::get_settings();
		$override_stack = isset( $settings['server_stack_override'] ) && is_string( $settings['server_stack_override'] )
			? self::sanitize_stack_override( $settings['server_stack_override'] )
			: 'auto';

		$effective_stack = ( 'auto' !== $override_stack ) ? $override_stack : $detected_stack;
		$label           = self::get_stack_label( $effective_stack );
		$detected_label  = self::get_stack_label( $detected_stack );

		// Avoid visually duplicating identical software strings (e.g. "Apache" under "Apache").
		$norm_software = strtolower( trim( $software ) );
		$norm_label    = strtolower( trim( $label ) );
		$show_software = (
			'' !== $norm_software &&
			$norm_software !== $norm_label &&
			$norm_software !== strtolower( $effective_back ) &&
			false === strpos( $norm_label, $norm_software )
		);

		return array(
			'type'              => $effective_stack,
			'detected_stack'    => $detected_stack,
			'detected_label'    => $detected_label,
			'override_stack'    => $override_stack,
			'effective_stack'   => $effective_stack,
			'is_overridden'     => ( 'auto' !== $override_stack ),
			'label'             => $label,
			'backend'           => $effective_back,
			'frontend_header'   => $front_server,
			'software'          => $software,
			'show_software'     => $show_software,
			'supports_htaccess' => self::stack_supports_htaccess( $effective_stack ),
		);
	}

	/**
	 * Detects the real client IP resolution posture behind reverse proxies or CDNs.
	 * Foundation for the Sprint 2 login rate limiter.
	 *
	 * @return array<string, mixed>
	 */
	public function detect_client_ip(): array {
		if ( 'cli' === PHP_SAPI ) {
			return array(
				'status'         => 'cli',
				'remote_addr'    => '',
				'proxy_headers'  => array(),
				'effective_ip'   => '',
				'trusted_source' => 'REMOTE_ADDR',
				'is_private_ra'  => false,
				'summary'        => __( 'Checked from CLI. Open this page in a browser to inspect real visitor IP forwarding.', 'pulseinspector' ),
			);
		}

		$raw_remote  = $this->get_server_var( 'REMOTE_ADDR' );
		$remote_addr = ( false !== filter_var( $raw_remote, FILTER_VALIDATE_IP ) ) ? $raw_remote : '';
		$is_private  = '' !== $remote_addr && false === filter_var(
			$remote_addr,
			FILTER_VALIDATE_IP,
			FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE
		);

		$candidate_headers = array(
			'HTTP_CF_CONNECTING_IP' => 'CF-Connecting-IP',
			'HTTP_TRUE_CLIENT_IP'   => 'True-Client-IP',
			'HTTP_X_REAL_IP'        => 'X-Real-IP',
			'HTTP_X_FORWARDED_FOR'  => 'X-Forwarded-For',
		);

		$proxy_headers = array();
		foreach ( $candidate_headers as $server_key => $header_name ) {
			$raw_val = $this->get_server_var( $server_key );
			if ( '' === $raw_val ) {
				continue;
			}

			// For X-Forwarded-For, take the first IP in the chain.
			$parts = explode( ',', $raw_val );
			$first = trim( (string) $parts[0] );

			if ( false !== filter_var( $first, FILTER_VALIDATE_IP ) ) {
				$proxy_headers[ $header_name ] = $first;
			}
		}

		if ( empty( $proxy_headers ) ) {
			if ( $is_private ) {
				return array(
					'status'         => 'warn',
					'remote_addr'    => $remote_addr,
					'proxy_headers'  => array(),
					'effective_ip'   => $remote_addr,
					'trusted_source' => 'REMOTE_ADDR',
					'is_private_ra'  => true,
					'summary'        => __( 'REMOTE_ADDR is a private/local IP with no proxy headers. Check local or reverse-proxy IP forwarding.', 'pulseinspector' ),
				);
			}

			return array(
				'status'         => 'ok',
				'remote_addr'    => $remote_addr,
				'proxy_headers'  => array(),
				'effective_ip'   => $remote_addr,
				'trusted_source' => 'REMOTE_ADDR',
				'is_private_ra'  => false,
				'summary'        => __( 'Direct public REMOTE_ADDR detected with no proxy override needed.', 'pulseinspector' ),
			);
		}

		$first_header_name = (string) array_key_first( $proxy_headers );
		$first_proxy_ip    = (string) $proxy_headers[ $first_header_name ];

		if ( ! $is_private && '' !== $remote_addr && $remote_addr === $first_proxy_ip ) {
			return array(
				'status'         => 'ok',
				'remote_addr'    => $remote_addr,
				'proxy_headers'  => $proxy_headers,
				'effective_ip'   => $remote_addr,
				'trusted_source' => 'REMOTE_ADDR',
				'is_private_ra'  => false,
				'summary'        => sprintf(
					/* translators: %s: Matching proxy header name (e.g., X-Real-IP or CF-Connecting-IP). */
					__( 'Reverse proxy already restores the real visitor IP into REMOTE_ADDR (matches %s). Safe for login rate limiting.', 'pulseinspector' ),
					$first_header_name
				),
			);
		}

		if ( $is_private ) {
			return array(
				'status'         => 'warn',
				'remote_addr'    => $remote_addr,
				'proxy_headers'  => $proxy_headers,
				'effective_ip'   => $first_proxy_ip,
				'trusted_source' => $first_header_name,
				'is_private_ra'  => true,
				'summary'        => sprintf(
					/* translators: 1: Private REMOTE_ADDR IP, 2: Proxy header name, 3: Client IP from proxy header. */
					__( 'REMOTE_ADDR (%1$s) is a local proxy IP while %2$s reports %3$s. Configure mod_remoteip/real_ip or trusted proxy mode before strict IP blocking.', 'pulseinspector' ),
					$remote_addr,
					$first_header_name,
					$first_proxy_ip
				),
			);
		}

		return array(
			'status'         => 'warn',
			'remote_addr'    => $remote_addr,
			'proxy_headers'  => $proxy_headers,
			'effective_ip'   => $remote_addr,
			'trusted_source' => 'REMOTE_ADDR',
			'is_private_ra'  => false,
			'summary'        => sprintf(
				/* translators: 1: Public REMOTE_ADDR IP, 2: Proxy header name, 3: Client IP from proxy header. */
				__( 'REMOTE_ADDR (%1$s) differs from %2$s (%3$s). If behind Cloudflare/CDN, verify trusted proxy IP restoration so visitors are not grouped under one proxy IP.', 'pulseinspector' ),
				$remote_addr,
				$first_header_name,
				$first_proxy_ip
			),
		);
	}

	/**
	 * Detects Cloudflare proxy presence from request headers.
	 *
	 * @return array<string, mixed>
	 */
	public function detect_cloudflare(): array {
		$signals    = array();
		$header_map = array(
			'HTTP_CF_RAY'           => 'CF-Ray',
			'HTTP_CF_CONNECTING_IP' => 'CF-Connecting-IP',
			'HTTP_CF_IPCOUNTRY'     => 'CF-IPCountry',
			'HTTP_CF_VISITOR'       => 'CF-Visitor',
		);

		foreach ( $header_map as $server_key => $header_label ) {
			if ( '' !== $this->get_server_var( $server_key ) ) {
				$signals[] = $header_label;
			}
		}

		$cdn_loop = strtolower( $this->get_server_var( 'HTTP_CDN_LOOP' ) );
		if ( '' !== $cdn_loop && false !== strpos( $cdn_loop, 'cloudflare' ) ) {
			$signals[] = 'CDN-Loop';
		}

		return array(
			'detected' => ! empty( $signals ),
			'signals'  => $signals,
		);
	}

	/**
	 * Detects whether WooCommerce is active and retrieves its version.
	 *
	 * @return array<string, mixed>
	 */
	public function detect_woocommerce(): array {
		$active  = class_exists( 'WooCommerce', false ) || defined( 'WC_VERSION' );
		$version = '';

		if ( defined( 'WC_VERSION' ) && is_string( WC_VERSION ) ) {
			$version = sanitize_text_field( WC_VERSION );
		}

		return array(
			'active'  => $active,
			'version' => $version,
		);
	}

	/**
	 * Collects PHP runtime version, human-friendly handler label, and resource limits.
	 *
	 * @return array<string, mixed>
	 */
	public function detect_php_limits(): array {
		$memory_limit    = ini_get( 'memory_limit' );
		$memory_str      = is_string( $memory_limit ) ? $memory_limit : '';
		$wp_memory_limit = defined( 'WP_MEMORY_LIMIT' ) && is_string( WP_MEMORY_LIMIT ) ? WP_MEMORY_LIMIT : '';
		$wp_mem_bytes    = '' !== $wp_memory_limit ? wp_convert_hr_to_bytes( $wp_memory_limit ) : 0;

		$upload_max = ini_get( 'upload_max_filesize' );
		$post_max   = ini_get( 'post_max_size' );
		$max_exec   = ini_get( 'max_execution_time' );
		$opcache    = ini_get( 'opcache.enable' );

		return array(
			'version'               => PHP_VERSION,
			'sapi'                  => PHP_SAPI,
			'handler_label'         => $this->format_php_handler( PHP_SAPI ),
			'memory_limit'          => $memory_str,
			'memory_limit_bytes'    => '' !== $memory_str ? wp_convert_hr_to_bytes( $memory_str ) : 0,
			'wp_memory_limit'       => $wp_memory_limit,
			'wp_memory_limit_bytes' => $wp_mem_bytes,
			'wp_memory_low'         => ( $wp_mem_bytes > 0 && $wp_mem_bytes < 134217728 ),
			'max_execution_time'    => is_numeric( $max_exec ) ? (int) $max_exec : 0,
			'upload_max_filesize'   => is_string( $upload_max ) ? $upload_max : '',
			'post_max_size'         => is_string( $post_max ) ? $post_max : '',
			'opcache_enabled'       => ! empty( $opcache ) && '0' !== $opcache && 'off' !== strtolower( (string) $opcache ),
		);
	}

	/**
	 * Collects WordPress and database metadata.
	 *
	 * @return array<string, mixed>
	 */
	public function detect_wordpress(): array {
		global $wpdb, $wp_version;

		$db_version = '';
		if ( isset( $wpdb ) && method_exists( $wpdb, 'db_version' ) ) {
			$raw_db     = $wpdb->db_version();
			$db_version = is_string( $raw_db ) ? $raw_db : '';
		}

		return array(
			'version'          => is_string( $wp_version ) ? $wp_version : '',
			'db_version'       => $db_version,
			'db_schema'        => (string) get_option( Migrator::OPTION_DB_VERSION, '' ),
			'is_multisite'     => is_multisite(),
			'wp_cron_disabled' => defined( 'DISABLE_WP_CRON' ) && DISABLE_WP_CRON,
			'tables'           => Migrator::get_tables_status(),
		);
	}

	/**
	 * Inspects the root .htaccess file using strict realpath() validation inside the WordPress home directory (get_home_path()).
	 *
	 * @return array<string, mixed>
	 */
	public function detect_htaccess(): array {
		$path = SafeRollback::get_validated_htaccess_path();

		$result = array(
			'path_valid'          => null !== $path,
			'exists'              => false,
			'readable'            => false,
			'writable'            => false,
			'dir_writable'        => false,
			'has_pulseinspector_block' => false,
			'sha256'              => '',
			'size_bytes'          => 0,
		);

		if ( null === $path ) {
			return $result;
		}

		$real_home = SafeRollback::get_validated_home_dir();
		if ( null !== $real_home ) {
			// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_is_writable -- Checking home directory write capability for diagnostics.
			$result['dir_writable'] = is_writable( $real_home );
		}

		if ( is_file( $path ) ) {
			$result['exists']   = true;
			$result['readable'] = is_readable( $path );
			// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_is_writable -- Checking .htaccess write capability for diagnostics.
			$result['writable'] = is_writable( $path );

			$size = filesize( $path );
			if ( false !== $size ) {
				$result['size_bytes'] = (int) $size;
			}

			if ( $result['readable'] ) {
				$content = SafeRollback::read_htaccess_locked( $path );
				if ( is_string( $content ) ) {
					$result['sha256']              = hash( 'sha256', $content );
					$result['has_pulseinspector_block'] = (
						false !== strpos( $content, SafeRollback::MARKER_START ) &&
						false !== strpos( $content, SafeRollback::MARKER_END )
					);
				}
			}
		} else {
			$result['writable'] = $result['dir_writable'];
		}

		return $result;
	}

	/**
	 * Runs read-only server acceleration audit checks (OPcache, Object Cache, Page Cache, DB Engines, WP-Cron).
	 *
	 * @param bool                 $woocommerce_active Whether WooCommerce is active.
	 * @param array<string, mixed> $loopback_probe     Stored home loopback response headers.
	 * @param bool                 $bypass_cache       Whether to bypass object cache for DB audit.
	 * @return array<string, mixed>
	 */
	public function get_speed_audit(
		bool $woocommerce_active,
		array $loopback_probe = array(),
		bool $bypass_cache = false
	): array {
		return array(
			'opcache'      => $this->audit_opcache( $woocommerce_active ),
			'object_cache' => $this->audit_object_cache(),
			'page_cache'   => $this->audit_page_cache( $loopback_probe ),
			'db_engines'   => $this->audit_database_engines( $bypass_cache ),
			'wp_cron'      => $this->audit_wp_cron(),
		);
	}

	/**
	 * Performs a lightweight loopback GET (body capped at 8 KB) to home_url( '/' ) to read server and cache headers.
	 *
	 * @return array<string, mixed>
	 */
	private function probe_loopback_home(): array {
		$url = home_url( '/' );

		$response = wp_remote_get(
			$url,
			array(
				'timeout'             => self::PROBE_TIMEOUT,
				'redirection'         => 3,
				'blocking'            => true,
				'limit_response_size' => 8192,
				'sslverify'           => (bool) apply_filters( 'pulseinspector_loopback_ssl_verify', false ),
				'headers'             => array(
					'Accept-Encoding'       => 'br, gzip, deflate',
					ProbeToken::HEADER_NAME => ProbeToken::issue(),
				),
			)
		);

		if ( is_wp_error( $response ) ) {
			return array(
				'ok'          => false,
				'http_status' => 0,
				'protocol'    => '',
				'headers'     => array(),
				'error'       => sanitize_text_field( $response->get_error_message() ),
				'checked_at'  => time(),
			);
		}

		$raw_headers = wp_remote_retrieve_headers( $response );
		$headers     = $this->normalize_headers( $raw_headers );

		return array(
			'ok'          => true,
			'http_status' => (int) wp_remote_retrieve_response_code( $response ),
			'protocol'    => $this->extract_http_protocol( $response, $headers ),
			'headers'     => $headers,
			'error'       => '',
			'checked_at'  => time(),
		);
	}

	/**
	 * Performs 3 lightweight HEAD requests against control static files (.css, image, .txt)
	 * to inspect Nginx static delivery bypass, compression, browser cache, and HTTP protocol.
	 *
	 * @return array<string, mixed>
	 */
	private function probe_static_assets(): array {
		$image_url = includes_url( 'images/spinner.gif' );
		if ( is_file( ABSPATH . WPINC . '/images/w-logo-blue.png' ) ) {
			$image_url = includes_url( 'images/w-logo-blue.png' );
		}

		$targets = array(
			'css'   => array(
				'label' => 'CSS (admin.css)',
				'url'   => PULSEINSPECTOR_URL . 'assets/css/admin.css',
				'text'  => true,
			),
			'image' => array(
				'label' => 'Image (WP Core)',
				'url'   => $image_url,
				'text'  => false,
			),
			'txt'   => array(
				'label' => 'Text (readme.txt)',
				'url'   => PULSEINSPECTOR_URL . 'readme.txt',
				'text'  => true,
			),
		);

		$results = array();

		foreach ( $targets as $key => $target ) {
			$response = wp_remote_head(
				$target['url'],
				array(
					'timeout'     => self::PROBE_TIMEOUT,
					'redirection' => 2,
					'blocking'    => true,
					'sslverify'   => (bool) apply_filters( 'pulseinspector_loopback_ssl_verify', false ),
					'headers'     => array(
						'Accept-Encoding'       => 'br, gzip, deflate',
						ProbeToken::HEADER_NAME => ProbeToken::issue(),
					),
				)
			);

			if ( is_wp_error( $response ) ) {
				$results[ $key ] = array(
					'label'            => $target['label'],
					'is_text'          => $target['text'],
					'ok'               => false,
					'http_status'      => 0,
					'server'           => '',
					'content_encoding' => '',
					'cache_control'    => '',
					'expires'          => '',
					'alt_svc'          => '',
					'protocol'         => '',
					'error'            => sanitize_text_field( $response->get_error_message() ),
				);
				continue;
			}

			$headers = $this->normalize_headers( wp_remote_retrieve_headers( $response ) );

			$results[ $key ] = array(
				'label'            => $target['label'],
				'is_text'          => $target['text'],
				'ok'               => ( 200 === (int) wp_remote_retrieve_response_code( $response ) ),
				'http_status'      => (int) wp_remote_retrieve_response_code( $response ),
				'server'           => $headers['server'] ?? '',
				'content_encoding' => $headers['content-encoding'] ?? '',
				'cache_control'    => $headers['cache-control'] ?? '',
				'expires'          => $headers['expires'] ?? '',
				'alt_svc'          => $headers['alt-svc'] ?? '',
				'protocol'         => $this->extract_http_protocol( $response, $headers ),
				'error'            => '',
			);
		}

		return array(
			'checked_at' => time(),
			'alpn'       => $this->probe_tls_alpn_protocol(),
			'files'      => $results,
		);
	}

	/**
	 * Performs a lightweight TLS ALPN handshake against the site's own HTTPS host to detect HTTP/2 support.
	 * WordPress Requests forces HTTP/1.1 over cURL, so ALPN verifies real HTTP/2 negotiation cleanly.
	 *
	 * @return string Negotiated ALPN protocol (e.g. 'h2', 'http/1.1') or empty string.
	 */
	private function probe_tls_alpn_protocol(): string {
		if ( ! function_exists( 'stream_socket_client' ) || ! extension_loaded( 'openssl' ) ) {
			return '';
		}

		$parts  = wp_parse_url( home_url( '/' ) );
		$scheme = is_array( $parts ) && isset( $parts['scheme'] ) ? strtolower( (string) $parts['scheme'] ) : '';
		$host   = is_array( $parts ) && isset( $parts['host'] ) ? (string) $parts['host'] : '';
		$port   = is_array( $parts ) && isset( $parts['port'] ) ? (int) $parts['port'] : 443;

		if ( 'https' !== $scheme || '' === $host || $port < 1 || $port > 65535 ) {
			return '';
		}

		$verify_ssl = (bool) apply_filters( 'pulseinspector_loopback_ssl_verify', false );
		$context    = stream_context_create(
			array(
				'ssl' => array(
					'alpn_protocols'   => 'h2,http/1.1',
					'SNI_enabled'      => true,
					'peer_name'        => $host,
					'verify_peer'      => $verify_ssl,
					'verify_peer_name' => $verify_ssl,
				),
			)
		);

		$errno  = 0;
		$errstr = '';
		$alpn   = '';

		// phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_set_error_handler -- Suppresses connection warning gracefully if host blocks loopback TLS.
		set_error_handler(
			static function (): bool {
				return true;
			}
		);

		try {
			$socket = stream_socket_client(
				'tls://' . $host . ':' . $port,
				$errno,
				$errstr,
				3,
				STREAM_CLIENT_CONNECT,
				$context
			);

			if ( is_resource( $socket ) ) {
				$meta = stream_get_meta_data( $socket );
				if ( isset( $meta['crypto']['alpn_protocol'] ) && is_string( $meta['crypto']['alpn_protocol'] ) ) {
					$alpn = strtolower( sanitize_text_field( $meta['crypto']['alpn_protocol'] ) );
				}
				// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Closing transient TLS probe socket.
				fclose( $socket );
			}
		} finally {
			restore_error_handler();
		}

		return $alpn;
	}

	/**
	 * Summarizes raw static asset HEAD probe results into actionable diagnostics.
	 *
	 * @param array<string, mixed> $static_probe Raw static probe data from snapshot.
	 * @param array<string, mixed> $web_server   Detected web server report.
	 * @return array<string, mixed>
	 */
	private function evaluate_static_probe( array $static_probe, array $web_server ): array {
		$files = isset( $static_probe['files'] ) && is_array( $static_probe['files'] )
			? $static_probe['files']
			: array();

		$servers           = array();
		$compression_types = array();
		$cache_found       = false;
		$cache_max_age     = 0;
		$has_h3            = false;
		$has_h2            = false;
		$protocol_label    = '';
		$ok_count          = 0;

		foreach ( $files as $file ) {
			if ( ! is_array( $file ) || empty( $file['ok'] ) ) {
				continue;
			}

			++$ok_count;

			$srv = isset( $file['server'] ) ? trim( (string) $file['server'] ) : '';
			if ( '' !== $srv && ! in_array( $srv, $servers, true ) ) {
				$servers[] = $srv;
			}

			if ( ! empty( $file['is_text'] ) ) {
				$enc = strtolower( trim( (string) ( $file['content_encoding'] ?? '' ) ) );
				if ( false !== strpos( $enc, 'br' ) ) {
					$compression_types['Brotli'] = true;
				} elseif ( false !== strpos( $enc, 'gzip' ) ) {
					$compression_types['Gzip'] = true;
				} elseif ( false !== strpos( $enc, 'zstd' ) ) {
					$compression_types['Zstd'] = true;
				}
			}

			$cc  = strtolower( (string) ( $file['cache_control'] ?? '' ) );
			$exp = trim( (string) ( $file['expires'] ?? '' ) );
			if ( '' !== $cc && false !== strpos( $cc, 'max-age=' ) ) {
				if ( 1 === preg_match( '/max-age=(\d+)/', $cc, $matches ) ) {
					$age = (int) $matches[1];
					if ( $age > 0 ) {
						$cache_found   = true;
						$cache_max_age = max( $cache_max_age, $age );
					}
				}
			} elseif ( '' !== $exp ) {
				$cache_found = true;
			}

			$proto   = strtoupper( (string) ( $file['protocol'] ?? '' ) );
			$alt_svc = strtolower( (string) ( $file['alt_svc'] ?? '' ) );
			if ( false !== strpos( $alt_svc, 'h3' ) || false !== strpos( $proto, 'HTTP/3' ) ) {
				$has_h3 = true;
			}
			if ( false !== strpos( $proto, 'HTTP/2' ) ) {
				$has_h2 = true;
			}
			if ( '' === $protocol_label && '' !== $proto ) {
				$protocol_label = $proto;
			}
		}

		// Also check TLS ALPN probe and current browser request protocol (WP Requests forces HTTP/1.1).
		$alpn = isset( $static_probe['alpn'] ) && is_string( $static_probe['alpn'] )
			? strtolower( $static_probe['alpn'] )
			: '';
		if ( 'h2' === $alpn ) {
			$has_h2 = true;
		} elseif ( 'h3' === $alpn ) {
			$has_h3 = true;
		}

		$req_proto = strtoupper( $this->get_server_var( 'SERVER_PROTOCOL' ) );
		if ( false !== strpos( $req_proto, 'HTTP/3' ) ) {
			$has_h3 = true;
		} elseif ( false !== strpos( $req_proto, 'HTTP/2' ) ) {
			$has_h2 = true;
		}

		if ( $has_h3 && $has_h2 ) {
			$protocol_display = 'HTTP/2 + HTTP/3 (QUIC)';
		} elseif ( $has_h3 ) {
			$protocol_display = 'HTTP/3 (QUIC)';
		} elseif ( $has_h2 ) {
			$protocol_display = 'HTTP/2';
		} elseif ( '' !== $protocol_label ) {
			$protocol_display = $protocol_label;
		} else {
			$protocol_display = 'HTTP/1.1';
		}

		$static_server_lower = strtolower( implode( ' ', $servers ) );
		$nginx_static        = ( false !== strpos( $static_server_lower, 'nginx' ) );
		$stack               = (string) ( $web_server['effective_stack'] ?? '' );
		$nginx_bypasses      = $nginx_static && in_array( $stack, array( 'nginx_apache', 'nginx_openlitespeed', 'pure_nginx' ), true );

		$compression_list  = array_keys( $compression_types );
		$compression_label = ! empty( $compression_list )
			? implode( ' / ', $compression_list )
			: __( 'Not detected', 'pulseinspector' );

		return array(
			'checked_at'        => isset( $static_probe['checked_at'] ) ? (int) $static_probe['checked_at'] : 0,
			'ok_count'          => $ok_count,
			'total_count'       => count( $files ),
			'servers'           => $servers,
			'nginx_bypass'      => $nginx_bypasses,
			'compression'       => $compression_label,
			'compression_ok'    => ! empty( $compression_list ),
			'browser_cache_ok'  => $cache_found,
			'browser_cache_age' => $cache_max_age,
			'protocol'          => $protocol_display,
			'protocol_modern'   => ( $has_h2 || $has_h3 ),
			'files'             => $files,
		);
	}

	/**
	 * Audits OPcache status, memory utilization, script slots, OOM restarts, and generates tailored recommendations.
	 *
	 * @param bool $woocommerce_active Whether WooCommerce is active.
	 * @return array<string, mixed>
	 */
	private function audit_opcache( bool $woocommerce_active ): array {
		$extension_loaded = extension_loaded( 'Zend OPcache' );
		$ini_enabled      = ini_get( 'opcache.enable' );
		$enabled          = $extension_loaded && ! empty( $ini_enabled ) && '0' !== $ini_enabled && 'off' !== strtolower( (string) $ini_enabled );

		$active_plugins = get_option( 'active_plugins', array() );
		$plugin_count   = is_array( $active_plugins ) ? count( $active_plugins ) : 0;
		$heavy_site     = $woocommerce_active || $plugin_count >= 15;
		$rec_initial_mb = $heavy_site ? 256 : 128;

		if ( ! $enabled ) {
			return array(
				'enabled'        => false,
				'status'         => 'warn',
				'restricted'     => false,
				'label'          => __( 'Disabled', 'pulseinspector' ),
				'metrics'        => array(),
				'recommendation' => sprintf(
					/* translators: 1: Recommended OPcache memory in MB (128 or 256), 2: Active plugin count. */
					__( 'Enable PHP OPcache in your hosting control panel with at least %1$d MB memory (based on your site profile and %2$d active plugins). OPcache typically cuts PHP execution time by 30-50%%.', 'pulseinspector' ),
					$rec_initial_mb,
					$plugin_count
				),
			);
		}

		$ini_mem_mb    = (int) ini_get( 'opcache.memory_consumption' );
		$ini_max_files = (int) ini_get( 'opcache.max_accelerated_files' );

		$status_data = $this->safe_get_opcache_status();

		if ( ! is_array( $status_data ) ) {
			$status = 'ok';
			$recs   = array();

			if ( $ini_mem_mb > 0 && $ini_mem_mb < $rec_initial_mb ) {
				$status = 'warn';
				$recs[] = sprintf(
					/* translators: 1: Current configured OPcache memory MB, 2: Recommended MB. */
					__( 'Configured opcache.memory_consumption is %1$d MB; consider increasing it to %2$d MB in your hosting panel.', 'pulseinspector' ),
					$ini_mem_mb,
					$rec_initial_mb
				);
			}

			$recs[] = __( 'Live OPcache metrics (hit rate / OOM restarts) are restricted by your hosting provider; showing php.ini limits instead.', 'pulseinspector' );

			return array(
				'enabled'        => true,
				'status'         => $status,
				'restricted'     => true,
				'label'          => __( 'Enabled (ini limits only)', 'pulseinspector' ),
				'metrics'        => array(
					'total_mb' => $ini_mem_mb,
					'max_keys' => $ini_max_files,
				),
				'recommendation' => implode( ' ', $recs ),
			);
		}

		$mem_usage  = isset( $status_data['memory_usage'] ) && is_array( $status_data['memory_usage'] ) ? $status_data['memory_usage'] : array();
		$statistics = isset( $status_data['opcache_statistics'] ) && is_array( $status_data['opcache_statistics'] ) ? $status_data['opcache_statistics'] : array();

		$used_bytes   = (float) ( $mem_usage['used_memory'] ?? 0 );
		$free_bytes   = (float) ( $mem_usage['free_memory'] ?? 0 );
		$wasted_bytes = (float) ( $mem_usage['wasted_memory'] ?? 0 );
		$total_bytes  = $used_bytes + $free_bytes + $wasted_bytes;

		$used_mb      = round( ( $used_bytes + $wasted_bytes ) / 1048576, 1 );
		$total_mb     = $total_bytes > 0 ? round( $total_bytes / 1048576, 1 ) : (float) $ini_mem_mb;
		$mem_used_pct = $total_bytes > 0 ? round( ( ( $used_bytes + $wasted_bytes ) / $total_bytes ) * 100, 1 ) : 0.0;

		$cached_scripts = (int) ( $statistics['num_cached_scripts'] ?? 0 );
		$max_keys       = (int) ( $statistics['max_cached_keys'] ?? $ini_max_files );
		$keys_used_pct  = $max_keys > 0 ? round( ( $cached_scripts / $max_keys ) * 100, 1 ) : 0.0;
		$hit_rate       = round( (float) ( $statistics['opcache_hit_rate'] ?? 0 ), 1 );
		$oom_restarts   = (int) ( $statistics['oom_restarts'] ?? 0 );

		$warnings = array();

		if ( $mem_used_pct >= 85.0 || $oom_restarts > 0 ) {
			$next_mb    = $this->next_opcache_memory_tier( (int) round( $total_mb ) );
			$warnings[] = sprintf(
				/* translators: 1: Current OPcache memory percentage, 2: OOM restarts count, 3: Next recommended memory tier in MB. */
				__( 'OPcache memory pressure detected (%1$s%% used, %2$d OOM restarts). Increase opcache.memory_consumption to %3$d MB in your hosting panel.', 'pulseinspector' ),
				number_format_i18n( $mem_used_pct, 1 ),
				$oom_restarts,
				$next_mb
			);
		}

		if ( $keys_used_pct >= 85.0 ) {
			$next_keys  = $this->next_opcache_keys_tier( $max_keys );
			$warnings[] = sprintf(
				/* translators: 1: Cached scripts percentage, 2: Recommended max_accelerated_files value. */
				__( 'OPcache script slots are nearly full (%1$s%% used). Increase opcache.max_accelerated_files to at least %2$d.', 'pulseinspector' ),
				number_format_i18n( $keys_used_pct, 1 ),
				$next_keys
			);
		}

		$is_warn = ! empty( $warnings );

		return array(
			'enabled'        => true,
			'status'         => $is_warn ? 'warn' : 'ok',
			'restricted'     => false,
			'label'          => $is_warn ? __( 'Enabled (Tuning Needed)', 'pulseinspector' ) : __( 'Enabled & Healthy', 'pulseinspector' ),
			'metrics'        => array(
				'hit_rate'       => $hit_rate,
				'used_mb'        => $used_mb,
				'total_mb'       => $total_mb,
				'mem_used_pct'   => $mem_used_pct,
				'cached_scripts' => $cached_scripts,
				'max_keys'       => $max_keys,
				'keys_used_pct'  => $keys_used_pct,
				'oom_restarts'   => $oom_restarts,
			),
			'recommendation' => $is_warn
				? implode( ' ', $warnings )
				: __( 'OPcache has comfortable memory headroom and script slot capacity. No changes needed.', 'pulseinspector' ),
		);
	}

	/**
	 * Audits Persistent Object Cache (Redis / Memcached drop-in and available PHP extensions).
	 *
	 * @return array<string, mixed>
	 */
	private function audit_object_cache(): array {
		$ext_active   = wp_using_ext_object_cache();
		$has_dropin   = defined( 'WP_CONTENT_DIR' ) && is_file( WP_CONTENT_DIR . '/object-cache.php' );
		$available    = array();

		if ( extension_loaded( 'redis' ) || class_exists( 'Redis', false ) ) {
			$available[] = 'Redis';
		}
		if ( extension_loaded( 'relay' ) ) {
			$available[] = 'Relay';
		}
		if ( extension_loaded( 'memcached' ) || class_exists( 'Memcached', false ) ) {
			$available[] = 'Memcached';
		}
		if ( extension_loaded( 'memcache' ) || class_exists( 'Memcache', false ) ) {
			$available[] = 'Memcache';
		}

		if ( $ext_active ) {
			$backend = __( 'External Object Cache', 'pulseinspector' );
			if ( defined( 'WP_REDIS_VERSION' ) || class_exists( 'WP_Redis', false ) || in_array( 'Redis', $available, true ) ) {
				$backend = 'Redis';
			} elseif ( in_array( 'Memcached', $available, true ) || in_array( 'Memcache', $available, true ) ) {
				$backend = 'Memcached';
			}

			return array(
				'active'         => true,
				'status'         => 'ok',
				'label'          => sprintf(
					/* translators: %s: Active object cache backend name (e.g., Redis or Memcached). */
					__( 'Active (%s)', 'pulseinspector' ),
					$backend
				),
				'available'      => $available,
				'recommendation' => __( 'Persistent Object Cache is active, reducing repeated SQL queries on every page load.', 'pulseinspector' ),
			);
		}

		if ( ! empty( $available ) ) {
			$rec = sprintf(
				/* translators: %s: Comma-separated list of available PHP object cache extensions (e.g. Redis, Memcached). */
				__( 'Not active yet, but PHP supports %s on this server. Enabling Redis or Memcached in your hosting panel can significantly reduce MySQL load.', 'pulseinspector' ),
				implode( ', ', $available )
			);
		} else {
			$rec = __( 'Not active and neither Redis nor Memcached PHP extensions were detected. This is normal on entry-level shared hosting.', 'pulseinspector' );
		}

		return array(
			'active'         => false,
			'status'         => ! empty( $available ) ? 'info' : 'neutral',
			'label'          => $has_dropin ? __( 'Drop-in Present (Inactive)', 'pulseinspector' ) : __( 'Not Active', 'pulseinspector' ),
			'available'      => $available,
			'recommendation' => $rec,
		);
	}

	/**
	 * Audits Page Cache presence from loopback home HTTP headers and WP_CACHE constant.
	 *
	 * @param array<string, mixed> $loopback_probe Stored home loopback response headers.
	 * @return array<string, mixed>
	 */
	private function audit_page_cache( array $loopback_probe ): array {
		$headers  = isset( $loopback_probe['headers'] ) && is_array( $loopback_probe['headers'] )
			? $loopback_probe['headers']
			: array();
		$wp_cache = defined( 'WP_CACHE' ) && WP_CACHE;

		$header_checks = array(
			'x-litespeed-cache' => 'LiteSpeed Cache',
			'x-lscache'         => 'LiteSpeed Cache',
			'x-fastcgi-cache'   => 'Nginx FastCGI Cache',
			'x-nginx-cache'     => 'Nginx Page Cache',
			'x-proxy-cache'     => 'Proxy Page Cache',
			'x-cache-status'    => 'Server Page Cache',
			'x-cache'           => 'Server Page Cache',
			'x-kinsta-cache'    => 'Kinsta Page Cache',
			'x-sg-cache'        => 'SiteGround Dynamic Cache',
			'x-wp-cf-super-cache' => 'Cloudflare Super Page Cache',
			'cf-cache-status'   => 'Cloudflare',
			'x-wp-super-cache'  => 'WP Super Cache',
			'x-w3tc-minify'     => 'W3 Total Cache',
		);

		$signals = array();
		$active  = false;

		foreach ( $header_checks as $header_key => $provider ) {
			if ( empty( $headers[ $header_key ] ) ) {
				continue;
			}

			$val       = (string) $headers[ $header_key ];
			$val_lower = strtolower( $val );

			// Cloudflare DYNAMIC means Cloudflare passed HTML through without page caching.
			if ( 'cf-cache-status' === $header_key && in_array( $val_lower, array( 'dynamic', 'bypass' ), true ) ) {
				continue;
			}

			$signals[] = $provider . ' (' . $header_key . ': ' . $val . ')';
			$active    = true;
		}

		if ( $active ) {
			return array(
				'active'         => true,
				'status'         => 'ok',
				'label'          => __( 'Detected', 'pulseinspector' ),
				'signals'        => $signals,
				'recommendation' => __( 'Full-page caching headers were detected on your homepage, which shields PHP and MySQL from anonymous traffic spikes.', 'pulseinspector' ),
			);
		}

		if ( $wp_cache ) {
			return array(
				'active'         => false,
				'status'         => 'info',
				'label'          => __( 'WP_CACHE Enabled (No Cache Header)', 'pulseinspector' ),
				'signals'        => array( 'WP_CACHE = true' ),
				'recommendation' => __( 'WP_CACHE is enabled in wp-config.php, though no explicit cache HIT header was observed on the loopback check. Verify your caching plugin is active.', 'pulseinspector' ),
			);
		}

		return array(
			'active'         => false,
			'status'         => 'warn',
			'label'          => __( 'Not Detected', 'pulseinspector' ),
			'signals'        => array(),
			'recommendation' => __( 'No server or plugin page cache header was detected on the homepage. Enabling a lightweight page cache dramatically reduces shared-hosting CPU usage.', 'pulseinspector' ),
		);
	}

	/**
	 * Audits MySQL/MariaDB storage engines across all tables in the current WordPress database.
	 *
	 * @param bool $bypass_cache Whether to bypass object cache.
	 * @return array<string, mixed>
	 */
	private function audit_database_engines( bool $bypass_cache = false ): array {
		global $wpdb;

		if ( ! $bypass_cache ) {
			$found  = false;
			$cached = wp_cache_get( 'db_engines', self::CACHE_GROUP, false, $found );
			if ( $found && is_array( $cached ) ) {
				return $cached;
			}
		}

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery -- Read-only audit of storage engines in current database.
		$rows = $wpdb->get_results(
			$wpdb->prepare(
				'SELECT ENGINE, COUNT(*) AS table_count FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() AND TABLE_TYPE = %s GROUP BY ENGINE',
				'BASE TABLE'
			),
			ARRAY_A
		);

		$engines      = array();
		$innodb_count = 0;
		$myisam_count = 0;
		$total_tables = 0;

		if ( is_array( $rows ) ) {
			foreach ( $rows as $row ) {
				$engine = isset( $row['ENGINE'] ) && is_string( $row['ENGINE'] ) ? $row['ENGINE'] : 'Unknown';
				$count  = isset( $row['table_count'] ) ? (int) $row['table_count'] : 0;

				$engines[ $engine ] = $count;
				$total_tables      += $count;

				if ( 'innodb' === strtolower( $engine ) ) {
					$innodb_count += $count;
				} elseif ( 'myisam' === strtolower( $engine ) ) {
					$myisam_count += $count;
				}
			}
		}

		$myisam_tables = array();
		if ( $myisam_count > 0 ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery -- Listing MyISAM tables for diagnostic warning.
			$names = $wpdb->get_col(
				$wpdb->prepare(
					'SELECT TABLE_NAME FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() AND TABLE_TYPE = %s AND ENGINE = %s ORDER BY TABLE_NAME ASC LIMIT 20',
					'BASE TABLE',
					'MyISAM'
				)
			);

			if ( is_array( $names ) ) {
				$myisam_tables = array_map( 'strval', $names );
			}
		}

		if ( $myisam_count > 0 ) {
			$result = array(
				'status'         => 'warn',
				'total_tables'   => $total_tables,
				'innodb_count'   => $innodb_count,
				'myisam_count'   => $myisam_count,
				'myisam_tables'  => $myisam_tables,
				'engines'        => $engines,
				'label'          => sprintf(
					/* translators: 1: Count of InnoDB tables, 2: Count of MyISAM tables. */
					__( '%1$d InnoDB / %2$d MyISAM', 'pulseinspector' ),
					$innodb_count,
					$myisam_count
				),
				'recommendation' => __( 'Legacy MyISAM tables lock the entire table on every write and lack crash recovery. Converting them to InnoDB improves concurrency and reliability.', 'pulseinspector' ),
			);
		} else {
			$result = array(
				'status'         => 'ok',
				'total_tables'   => $total_tables,
				'innodb_count'   => $innodb_count,
				'myisam_count'   => 0,
				'myisam_tables'  => array(),
				'engines'        => $engines,
				'label'          => sprintf(
					/* translators: %d: Total number of InnoDB tables. */
					__( 'All %d tables use InnoDB', 'pulseinspector' ),
					$innodb_count
				),
				'recommendation' => __( 'All database tables use InnoDB with row-level locking and crash safety.', 'pulseinspector' ),
			);
		}

		wp_cache_set( 'db_engines', $result, self::CACHE_GROUP, 300 );

		return $result;
	}

	/**
	 * Audits WordPress cron execution mode (DISABLE_WP_CRON / ALTERNATE_WP_CRON).
	 *
	 * @return array<string, mixed>
	 */
	private function audit_wp_cron(): array {
		$disabled  = defined( 'DISABLE_WP_CRON' ) && DISABLE_WP_CRON;
		$alternate = defined( 'ALTERNATE_WP_CRON' ) && ALTERNATE_WP_CRON;

		if ( $disabled ) {
			return array(
				'disabled'       => true,
				'status'         => 'ok',
				'label'          => __( 'System Cron Mode (DISABLE_WP_CRON = true)', 'pulseinspector' ),
				'recommendation' => __( 'Scheduled tasks are offloaded from visitor page loads. Ensure a real server cron job calls wp-cron.php every 5-15 minutes.', 'pulseinspector' ),
			);
		}

		if ( $alternate ) {
			return array(
				'disabled'       => false,
				'status'         => 'info',
				'label'          => __( 'Alternate WP-Cron Mode', 'pulseinspector' ),
				'recommendation' => __( 'ALTERNATE_WP_CRON is enabled (uses browser redirects). Switching to a real server cron job with DISABLE_WP_CRON is cleaner for visitors and SEO.', 'pulseinspector' ),
			);
		}

		return array(
			'disabled'       => false,
			'status'         => 'info',
			'label'          => __( 'Default WP-Cron (Visitor-Triggered)', 'pulseinspector' ),
			'recommendation' => __( 'WordPress triggers scheduled jobs during normal visitor requests. On busy or low-CPU shared hosting, moving to a real server cron job (DISABLE_WP_CRON = true) prevents random latency spikes.', 'pulseinspector' ),
		);
	}

	/**
	 * Detects the PHP backend web server from SERVER_SOFTWARE, LiteSpeed vars, and PHP_SAPI.
	 *
	 * @return string One of: apache, openlitespeed, nginx, iis, caddy, cli, unknown.
	 */
	private function detect_backend_server(): string {
		$software  = strtolower( $this->get_server_var( 'SERVER_SOFTWARE' ) );
		$litespeed = $this->get_server_var( 'LITESPEED_SERVER_TYPE' );
		$lsws      = $this->get_server_var( 'LSWS_EDITION' );

		if ( false !== strpos( $software, 'apache' ) ) {
			return 'apache';
		}

		if (
			'' !== $litespeed ||
			'' !== $lsws ||
			false !== strpos( $software, 'openlitespeed' ) ||
			false !== strpos( $software, 'litespeed' )
		) {
			return 'openlitespeed';
		}

		if ( false !== strpos( $software, 'nginx' ) ) {
			return 'nginx';
		}

		if ( false !== strpos( $software, 'iis' ) || false !== strpos( $software, 'microsoft' ) ) {
			return 'iis';
		}

		if ( false !== strpos( $software, 'caddy' ) ) {
			return 'caddy';
		}

		if ( function_exists( 'apache_get_version' ) ) {
			return 'apache';
		}

		if ( 'litespeed' === PHP_SAPI ) {
			return 'openlitespeed';
		}

		if ( 'cli' === PHP_SAPI ) {
			return 'cli';
		}

		return 'unknown';
	}

	/**
	 * Maps raw PHP_SAPI values to clear human-friendly PHP handler labels.
	 *
	 * @param string $sapi PHP_SAPI value.
	 * @return string
	 */
	private function format_php_handler( string $sapi ): string {
		$map = array(
			'litespeed'      => 'LSAPI',
			'fpm-fcgi'       => 'PHP-FPM',
			'cgi-fcgi'       => 'CGI / FastCGI',
			'apache2handler' => 'Apache mod_php',
			'cli'            => 'CLI',
		);

		$lower = strtolower( $sapi );

		return isset( $map[ $lower ] ) ? $map[ $lower ] : $sapi;
	}

	/**
	 * Safely calls opcache_get_status(false) only if available and unrestricted by host policy.
	 *
	 * @return array<string, mixed>|null
	 */
	private function safe_get_opcache_status(): ?array {
		if ( ! function_exists( 'opcache_get_status' ) ) {
			return null;
		}

		$disabled_raw = ini_get( 'disable_functions' );
		if ( is_string( $disabled_raw ) && '' !== $disabled_raw ) {
			$disabled_list = array_map( 'trim', explode( ',', strtolower( $disabled_raw ) ) );
			if ( in_array( 'opcache_get_status', $disabled_list, true ) ) {
				return null;
			}
		}

		$restrict_api = ini_get( 'opcache.restrict_api' );
		if ( is_string( $restrict_api ) && '' !== trim( $restrict_api ) ) {
			$script = $this->get_server_var( 'SCRIPT_FILENAME' );
			if ( '' === $script || 0 !== strpos( $script, trim( $restrict_api ) ) ) {
				return null;
			}
		}

		$status = opcache_get_status( false );

		return is_array( $status ) ? $status : null;
	}

	/**
	 * Returns the next recommended opcache.memory_consumption tier in MB.
	 *
	 * @param int $current_mb Current memory consumption in MB.
	 * @return int
	 */
	private function next_opcache_memory_tier( int $current_mb ): int {
		if ( $current_mb <= 64 ) {
			return 128;
		}
		if ( $current_mb <= 128 ) {
			return 256;
		}

		return 512;
	}

	/**
	 * Returns the next recommended opcache.max_accelerated_files tier.
	 *
	 * @param int $current_keys Current max_cached_keys value.
	 * @return int
	 */
	private function next_opcache_keys_tier( int $current_keys ): int {
		if ( $current_keys <= 4000 ) {
			return 10000;
		}
		if ( $current_keys <= 10000 ) {
			return 20000;
		}

		return 32531;
	}

	/**
	 * Normalizes WP HTTP API response headers into a lowercase-keyed string array.
	 *
	 * @param mixed $raw_headers Raw headers from wp_remote_retrieve_headers().
	 * @return array<string, string>
	 */
	private function normalize_headers( $raw_headers ): array {
		$normalized = array();

		if ( is_object( $raw_headers ) && method_exists( $raw_headers, 'getAll' ) ) {
			$raw_headers = $raw_headers->getAll();
		}

		if ( ! is_array( $raw_headers ) && ! ( $raw_headers instanceof \Traversable ) ) {
			return $normalized;
		}

		foreach ( $raw_headers as $name => $value ) {
			$key = strtolower( sanitize_text_field( (string) $name ) );
			if ( '' === $key ) {
				continue;
			}

			if ( is_array( $value ) ) {
				$value = implode( ', ', array_map( 'strval', $value ) );
			}

			$normalized[ $key ] = sanitize_text_field( (string) $value );
		}

		return $normalized;
	}

	/**
	 * Extracts the negotiated HTTP protocol version from a WP HTTP API response and Alt-Svc header.
	 *
	 * @param array<string, mixed>  $response WP HTTP API response array.
	 * @param array<string, string> $headers  Normalized headers.
	 * @return string
	 */
	private function extract_http_protocol( array $response, array $headers ): string {
		$alt_svc = strtolower( (string) ( $headers['alt-svc'] ?? '' ) );
		$proto   = '';

		if ( isset( $response['http_response'] ) && is_object( $response['http_response'] ) ) {
			$http_response = $response['http_response'];
			if ( method_exists( $http_response, 'get_response_object' ) ) {
				$raw_obj = $http_response->get_response_object();
				if ( is_object( $raw_obj ) && isset( $raw_obj->protocol_version ) && is_numeric( $raw_obj->protocol_version ) ) {
					$ver = (float) $raw_obj->protocol_version;
					if ( $ver >= 3.0 ) {
						$proto = 'HTTP/3';
					} elseif ( $ver >= 2.0 ) {
						$proto = 'HTTP/2';
					} elseif ( $ver >= 1.1 ) {
						$proto = 'HTTP/1.1';
					}
				}
			}
		}

		if ( false !== strpos( $alt_svc, 'h3' ) ) {
			return ( 'HTTP/2' === $proto ) ? 'HTTP/2 + HTTP/3' : 'HTTP/3';
		}

		return $proto;
	}

	/**
	 * Safely reads and sanitizes a $_SERVER variable.
	 *
	 * @param string $key Server variable key.
	 * @return string
	 */
	private function get_server_var( string $key ): string {
		if ( ! isset( $_SERVER[ $key ] ) || ! is_string( $_SERVER[ $key ] ) ) {
			return '';
		}

		return sanitize_text_field( wp_unslash( $_SERVER[ $key ] ) );
	}
}
