<?php
/**
 * Atomic traffic & passive 1-in-N performance collector (Bucket 1 & Bucket 2).
 * Without external Object Cache: performs a single atomic row-level SQL upsert into {prefix}pulseinspector_metrics_hourly (0 wp_options writes).
 * With external Object Cache (Redis/Memcached): buffers in RAM with atomic wp_cache_add flush lock to prevent double-flush.
 *
 * @package PulseInspector\Modules\Radar
 */

namespace PulseInspector\Modules\Radar;

use PulseInspector\Core\Plugin;
use PulseInspector\Core\ProbeToken;

defined( 'ABSPATH' ) || exit;

/**
 * Class TrafficCollector
 */
final class TrafficCollector {

	/**
	 * External object cache group used only when wp_using_ext_object_cache() is true.
	 *
	 * @var string
	 */
	private const CACHE_GROUP = 'pulseinspector_radar_buf';

	/**
	 * Cache key for RAM buffer when external object cache is active.
	 *
	 * @var string
	 */
	private const BUFFER_KEY = 'hourly_buf';

	/**
	 * Cache key for atomic flush mutex when external object cache is active.
	 *
	 * @var string
	 */
	private const FLUSH_LOCK_KEY = 'flush_lock';

	/**
	 * Maximum seconds before a non-empty RAM buffer flushes to the hourly DB bucket.
	 *
	 * @var int
	 */
	private const FLUSH_MAX_AGE_SECONDS = 60;

	/**
	 * Suspicious bot / scraper User-Agent fragments tracked in Bucket 1.
	 *
	 * @var array<int, string>
	 */
	private const BOT_SIGNATURES = array(
		'gptbot',
		'claudebot',
		'ccbot',
		'bytespider',
		'amazonbot',
		'semrushbot',
		'ahrefsbot',
		'mj12bot',
		'dotbot',
		'blexbot',
		'dataforseobot',
		'petalbot',
		'perplexitybot',
		'scrapy',
		'python-requests',
		'curl/',
		'wget/',
		'go-http-client',
	);

	/**
	 * Request start microtime.
	 *
	 * @var float
	 */
	private float $request_start;

	/**
	 * Whether the current request was intercepted/blocked by Shield PHP hooks.
	 *
	 * @var bool
	 */
	private bool $was_blocked = false;

	/**
	 * Metrics repository instance.
	 *
	 * @var MetricsRepository
	 */
	private MetricsRepository $repository;

	/**
	 * Constructor.
	 *
	 * @param MetricsRepository $repository Metrics repository instance.
	 */
	public function __construct( MetricsRepository $repository ) {
		$this->repository    = $repository;
		$this->request_start = isset( $_SERVER['REQUEST_TIME_FLOAT'] ) && is_numeric( $_SERVER['REQUEST_TIME_FLOAT'] )
			? (float) $_SERVER['REQUEST_TIME_FLOAT']
			: microtime( true );
	}

	/**
	 * Registers lightweight shutdown collector and Shield block counter hooks.
	 *
	 * @return void
	 */
	public function register_hooks(): void {
		if ( 'cli' === PHP_SAPI || wp_doing_cron() ) {
			return;
		}

		add_action( 'pulseinspector_request_blocked', array( $this, 'mark_request_blocked' ), 10, 0 );
		add_action( 'shutdown', array( $this, 'collect_on_shutdown' ), 999 );
	}

	/**
	 * Marks the current request as blocked by PulseInspector Shield.
	 *
	 * @return void
	 */
	public function mark_request_blocked(): void {
		$this->was_blocked = true;
	}

	/**
	 * Classifies the current HTTP request and passively samples 1-in-N requests.
	 * Without external Object Cache: executes one atomic SQL upsert into {prefix}pulseinspector_metrics_hourly (0 wp_options writes).
	 * With external Object Cache: batches in RAM with atomic flush mutex.
	 *
	 * @return void
	 */
	public function collect_on_shutdown(): void {
		if ( $this->should_skip_request() ) {
			return;
		}

		$settings        = Plugin::get_settings();
		$radar           = isset( $settings['radar'] ) && is_array( $settings['radar'] ) ? $settings['radar'] : array();
		$sample_rate     = max( 1, min( 500, (int) ( $radar['sample_rate'] ?? 50 ) ) );
		$flush_threshold = max( 1, min( 100, (int) ( $radar['flush_threshold'] ?? 10 ) ) );

		$hour_bucket = gmdate( 'Y-m-d H:00:00' );
		$delta       = $this->classify_current_request();

		// Passive 1-in-N sampling for PHP generation time, Peak RAM, and SQL count.
		if ( 1 === wp_rand( 1, $sample_rate ) ) {
			$elapsed_ms             = max( 0.1, ( microtime( true ) - $this->request_start ) * 1000.0 );
			$peak_ram_kb            = (int) round( memory_get_peak_usage( true ) / 1024 );
			$sql_count              = function_exists( 'get_num_queries' ) ? (int) get_num_queries() : 0;
			$delta['sample_count']  = 1;
			$delta['avg_php_ms']    = round( $elapsed_ms, 2 );
			$delta['peak_ram_kb']   = $peak_ram_kb;
			$delta['avg_sql_count'] = (float) $sql_count;
		}

		if ( ! wp_using_ext_object_cache() ) {
			// Atomic InnoDB row-level increment in {prefix}pulseinspector_metrics_hourly — zero wp_options writes, zero RMW race!
			$this->repository->upsert_bucket( $hour_bucket, $delta );
			return;
		}

		$this->accumulate_in_ext_cache( $hour_bucket, $delta, $flush_threshold );
	}

	/**
	 * Flushes any buffered RAM counters (only relevant when external Object Cache is active).
	 * Protected by an atomic wp_cache_add() lock to eliminate double-flush under concurrency.
	 *
	 * @return bool True if a non-empty external-cache buffer was flushed.
	 */
	public function flush_buffer(): bool {
		if ( ! wp_using_ext_object_cache() ) {
			// Clean up any legacy Sprint 3 transient if left over from an earlier version.
			if ( false !== get_option( '_transient_pulseinspector_radar_buf', false ) ) {
				delete_transient( 'pulseinspector_radar_buf' );
			}
			return false;
		}

		if ( ! wp_cache_add( self::FLUSH_LOCK_KEY, 1, self::CACHE_GROUP, 15 ) ) {
			return false;
		}

		try {
			$found  = false;
			$buffer = wp_cache_get( self::BUFFER_KEY, self::CACHE_GROUP, false, $found );
			if ( ! $found || ! is_array( $buffer ) || empty( $buffer['hour_bucket'] ) || empty( $buffer['delta'] ) ) {
				return false;
			}

			wp_cache_delete( self::BUFFER_KEY, self::CACHE_GROUP );

			return $this->repository->upsert_bucket(
				(string) $buffer['hour_bucket'],
				(array) $buffer['delta']
			);
		} finally {
			wp_cache_delete( self::FLUSH_LOCK_KEY, self::CACHE_GROUP );
		}
	}

	/**
	 * Buffers deltas in external Redis/Memcached RAM and flushes atomically on threshold, age, or hour rollover.
	 *
	 * @param string               $hour_bucket     Current UTC hour bucket.
	 * @param array<string, mixed> $delta           Single-request delta.
	 * @param int                  $flush_threshold Minimum hits before DB flush.
	 * @return void
	 */
	private function accumulate_in_ext_cache( string $hour_bucket, array $delta, int $flush_threshold ): void {
		$found  = false;
		$buffer = wp_cache_get( self::BUFFER_KEY, self::CACHE_GROUP, false, $found );

		if (
			$found &&
			is_array( $buffer ) &&
			! empty( $buffer['hour_bucket'] ) &&
			(string) $buffer['hour_bucket'] !== $hour_bucket &&
			! empty( $buffer['delta'] )
		) {
			$this->flush_buffer();
			$found  = false;
			$buffer = false;
		}

		if ( ! $found || ! is_array( $buffer ) || empty( $buffer['delta'] ) ) {
			$buffer = array(
				'hour_bucket' => $hour_bucket,
				'started_at'  => time(),
				'delta'       => $delta,
			);
		} else {
			$buffer['delta'] = $this->merge_deltas( (array) $buffer['delta'], $delta );
		}

		$buffered_hits = (int) ( $buffer['delta']['total_hits'] ?? 0 );
		$age           = time() - (int) ( $buffer['started_at'] ?? time() );

		wp_cache_set( self::BUFFER_KEY, $buffer, self::CACHE_GROUP, HOUR_IN_SECONDS );

		if ( $buffered_hits >= $flush_threshold || $age >= self::FLUSH_MAX_AGE_SECONDS ) {
			$this->flush_buffer();
		}
	}

	/**
	 * Classifies the current HTTP request into Bucket 1 counters without heavy parsing.
	 *
	 * @return array<string, mixed>
	 */
	private function classify_current_request(): array {
		$uri   = $this->get_server_str( 'REQUEST_URI' );
		$query = $this->get_server_str( 'QUERY_STRING' );
		$ua    = strtolower( $this->get_server_str( 'HTTP_USER_AGENT' ) );

		$uri_lower   = strtolower( $uri );
		$query_lower = strtolower( $query );

		$is_ajax   = wp_doing_ajax() || ( false !== strpos( $uri_lower, 'admin-ajax.php' ) );
		$is_search = ( 1 === preg_match( '/(^|&)s=/', $query_lower ) );
		$is_login  = ( false !== strpos( $uri_lower, 'wp-login.php' ) );
		$is_xmlrpc = ( false !== strpos( $uri_lower, 'xmlrpc.php' ) );
		$is_woo    = (
			false !== strpos( $query_lower, 'filter_' ) ||
			false !== strpos( $query_lower, 'min_price=' ) ||
			false !== strpos( $query_lower, 'max_price=' ) ||
			false !== strpos( $query_lower, 'wc-ajax=' )
		);

		$is_bot = ( '' === $ua );
		if ( ! $is_bot ) {
			foreach ( self::BOT_SIGNATURES as $sig ) {
				if ( false !== strpos( $ua, $sig ) ) {
					$is_bot = true;
					break;
				}
			}
		}

		return array(
			'total_hits'      => 1,
			'bot_hits'        => $is_bot ? 1 : 0,
			'blocked_hits'    => $this->was_blocked ? 1 : 0,
			'search_hits'     => $is_search ? 1 : 0,
			'login_hits'      => $is_login ? 1 : 0,
			'xmlrpc_hits'     => $is_xmlrpc ? 1 : 0,
			'woo_filter_hits' => $is_woo ? 1 : 0,
			'ajax_hits'       => $is_ajax ? 1 : 0,
			'sample_count'    => 0,
			'avg_php_ms'      => 0.0,
			'peak_ram_kb'     => 0,
			'avg_sql_count'   => 0.0,
		);
	}

	/**
	 * Merges two metric delta arrays while preserving weighted averages and peak RAM.
	 *
	 * @param array<string, mixed> $base  Existing delta.
	 * @param array<string, mixed> $added Incoming delta.
	 * @return array<string, mixed>
	 */
	private function merge_deltas( array $base, array $added ): array {
		$sc1 = (int) ( $base['sample_count'] ?? 0 );
		$sc2 = (int) ( $added['sample_count'] ?? 0 );
		$sc  = $sc1 + $sc2;

		$avg_php = $sc > 0
			? ( ( (float) ( $base['avg_php_ms'] ?? 0 ) * $sc1 ) + ( (float) ( $added['avg_php_ms'] ?? 0 ) * $sc2 ) ) / $sc
			: 0.0;
		$avg_sql = $sc > 0
			? ( ( (float) ( $base['avg_sql_count'] ?? 0 ) * $sc1 ) + ( (float) ( $added['avg_sql_count'] ?? 0 ) * $sc2 ) ) / $sc
			: 0.0;

		return array(
			'total_hits'      => (int) ( $base['total_hits'] ?? 0 ) + (int) ( $added['total_hits'] ?? 0 ),
			'bot_hits'        => (int) ( $base['bot_hits'] ?? 0 ) + (int) ( $added['bot_hits'] ?? 0 ),
			'blocked_hits'    => (int) ( $base['blocked_hits'] ?? 0 ) + (int) ( $added['blocked_hits'] ?? 0 ),
			'search_hits'     => (int) ( $base['search_hits'] ?? 0 ) + (int) ( $added['search_hits'] ?? 0 ),
			'login_hits'      => (int) ( $base['login_hits'] ?? 0 ) + (int) ( $added['login_hits'] ?? 0 ),
			'xmlrpc_hits'     => (int) ( $base['xmlrpc_hits'] ?? 0 ) + (int) ( $added['xmlrpc_hits'] ?? 0 ),
			'woo_filter_hits' => (int) ( $base['woo_filter_hits'] ?? 0 ) + (int) ( $added['woo_filter_hits'] ?? 0 ),
			'ajax_hits'       => (int) ( $base['ajax_hits'] ?? 0 ) + (int) ( $added['ajax_hits'] ?? 0 ),
			'sample_count'    => $sc,
			'avg_php_ms'      => round( $avg_php, 2 ),
			'peak_ram_kb'     => max( (int) ( $base['peak_ram_kb'] ?? 0 ), (int) ( $added['peak_ram_kb'] ?? 0 ) ),
			'avg_sql_count'   => round( $avg_sql, 2 ),
		);
	}

	/**
	 * Skips ONLY authenticated one-time internal probes, PulseInspector REST endpoints, and non-AJAX wp-admin requests.
	 * External clients cannot bypass accounting via static query params or spoofed headers.
	 *
	 * @return bool
	 */
	private function should_skip_request(): bool {
		$probe_token = $this->get_server_str( ProbeToken::SERVER_KEY );
		if ( '' !== $probe_token && ProbeToken::consume( $probe_token ) ) {
			return true;
		}

		$uri = strtolower( $this->get_server_str( 'REQUEST_URI' ) );
		if ( false !== strpos( $uri, '/wp-json/pulseinspector/' ) ) {
			return true;
		}

		if ( is_admin() && ! wp_doing_ajax() ) {
			return true;
		}

		return false;
	}

	/**
	 * Safely reads and sanitizes a $_SERVER string.
	 *
	 * @param string $key Server variable key.
	 * @return string
	 */
	private function get_server_str( string $key ): string {
		if ( ! isset( $_SERVER[ $key ] ) || ! is_string( $_SERVER[ $key ] ) ) {
			return '';
		}

		return sanitize_text_field( wp_unslash( $_SERVER[ $key ] ) );
	}
}
