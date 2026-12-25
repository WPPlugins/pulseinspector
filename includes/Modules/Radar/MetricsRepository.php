<?php
/**
 * Hourly metrics repository for {prefix}pulseinspector_metrics_hourly with 14-day retention.
 *
 * @package PulseInspector\Modules\Radar
 */

namespace PulseInspector\Modules\Radar;

use PulseInspector\Core\Migrator;

defined( 'ABSPATH' ) || exit;

/**
 * Class MetricsRepository
 */
final class MetricsRepository {

	/**
	 * WP-Cron hook for daily 14-day metrics rotation.
	 *
	 * @var string
	 */
	public const PRUNE_CRON_HOOK = 'pulseinspector_prune_metrics';

	/**
	 * Default metrics retention period in days.
	 *
	 * @var int
	 */
	public const RETENTION_DAYS = 14;

	/**
	 * Object cache group for metrics queries.
	 *
	 * @var string
	 */
	private const CACHE_GROUP = 'pulseinspector_radar';

	/**
	 * Atomically upserts an aggregated hourly bucket into {prefix}pulseinspector_metrics_hourly.
	 * Uses explicit bound parameters in ON DUPLICATE KEY UPDATE for MySQL 5.7/8.4 strict compatibility.
	 *
	 * @param string               $hour_bucket UTC datetime truncated to the hour (Y-m-d H:00:00).
	 * @param array<string, mixed> $delta       Aggregated counters and sample metrics to merge.
	 * @return bool
	 */
	public function upsert_bucket( string $hour_bucket, array $delta ): bool {
		global $wpdb;

		if ( ! Migrator::table_exists( 'metrics_hourly' ) ) {
			return false;
		}

		$table           = Migrator::get_table_name( 'metrics_hourly' );
		$total_hits      = max( 0, (int) ( $delta['total_hits'] ?? 0 ) );
		$bot_hits        = max( 0, (int) ( $delta['bot_hits'] ?? 0 ) );
		$blocked_hits    = max( 0, (int) ( $delta['blocked_hits'] ?? 0 ) );
		$search_hits     = max( 0, (int) ( $delta['search_hits'] ?? 0 ) );
		$login_hits      = max( 0, (int) ( $delta['login_hits'] ?? 0 ) );
		$xmlrpc_hits     = max( 0, (int) ( $delta['xmlrpc_hits'] ?? 0 ) );
		$woo_filter_hits = max( 0, (int) ( $delta['woo_filter_hits'] ?? 0 ) );
		$ajax_hits       = max( 0, (int) ( $delta['ajax_hits'] ?? 0 ) );
		$sample_count    = max( 0, (int) ( $delta['sample_count'] ?? 0 ) );
		$avg_php_ms      = max( 0.0, (float) ( $delta['avg_php_ms'] ?? 0.0 ) );
		$peak_ram_kb     = max( 0, (int) ( $delta['peak_ram_kb'] ?? 0 ) );
		$avg_sql_count   = max( 0.0, (float) ( $delta['avg_sql_count'] ?? 0.0 ) );

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Atomic hourly upsert into custom metrics table.
		$res = $wpdb->query(
			$wpdb->prepare(
				'INSERT INTO %i (
					hour_bucket, total_hits, bot_hits, blocked_hits, search_hits,
					login_hits, xmlrpc_hits, woo_filter_hits, ajax_hits,
					sample_count, avg_php_ms, peak_ram_kb, avg_sql_count, created_at
				) VALUES (
					%s, %d, %d, %d, %d,
					%d, %d, %d, %d,
					%d, %f, %d, %f, %s
				)
				ON DUPLICATE KEY UPDATE
					avg_php_ms = IF(sample_count + %d > 0, ((avg_php_ms * sample_count) + (%f * %d)) / (sample_count + %d), avg_php_ms),
					avg_sql_count = IF(sample_count + %d > 0, ((avg_sql_count * sample_count) + (%f * %d)) / (sample_count + %d), avg_sql_count),
					peak_ram_kb = GREATEST(peak_ram_kb, %d),
					sample_count = sample_count + %d,
					total_hits = total_hits + %d,
					bot_hits = bot_hits + %d,
					blocked_hits = blocked_hits + %d,
					search_hits = search_hits + %d,
					login_hits = login_hits + %d,
					xmlrpc_hits = xmlrpc_hits + %d,
					woo_filter_hits = woo_filter_hits + %d,
					ajax_hits = ajax_hits + %d',
				$table,
				$hour_bucket,
				$total_hits,
				$bot_hits,
				$blocked_hits,
				$search_hits,
				$login_hits,
				$xmlrpc_hits,
				$woo_filter_hits,
				$ajax_hits,
				$sample_count,
				$avg_php_ms,
				$peak_ram_kb,
				$avg_sql_count,
				gmdate( 'Y-m-d H:i:s' ),
				$sample_count,
				$avg_php_ms,
				$sample_count,
				$sample_count,
				$sample_count,
				$avg_sql_count,
				$sample_count,
				$sample_count,
				$peak_ram_kb,
				$sample_count,
				$total_hits,
				$bot_hits,
				$blocked_hits,
				$search_hits,
				$login_hits,
				$xmlrpc_hits,
				$woo_filter_hits,
				$ajax_hits
			)
		);

		$this->invalidate_cache();

		return ( false !== $res );
	}

	/**
	 * Returns chart-ready time series and summary totals for '24h' (24 hourly points) or '7d' (7 daily points).
	 *
	 * @param string $range Either '24h' or '7d'.
	 * @return array<string, mixed>
	 */
	public function get_series( string $range = '24h' ): array {
		$safe_range = ( '7d' === $range ) ? '7d' : '24h';
		$cache_key  = 'series_' . $safe_range;
		$found      = false;
		$cached     = wp_cache_get( $cache_key, self::CACHE_GROUP, false, $found );

		if ( $found && is_array( $cached ) ) {
			return $cached;
		}

		$hours  = ( '7d' === $safe_range ) ? 168 : 24;
		$cutoff = gmdate( 'Y-m-d H:00:00', time() - ( ( $hours - 1 ) * HOUR_IN_SECONDS ) );
		$rows   = $this->fetch_rows_since( $cutoff );

		$indexed = array();
		foreach ( $rows as $row ) {
			if ( isset( $row['hour_bucket'] ) ) {
				$indexed[ (string) $row['hour_bucket'] ] = $row;
			}
		}

		$points = array();
		if ( '24h' === $safe_range ) {
			$now_hour = (int) floor( time() / HOUR_IN_SECONDS ) * HOUR_IN_SECONDS;
			for ( $i = 23; $i >= 0; --$i ) {
				$ts     = $now_hour - ( $i * HOUR_IN_SECONDS );
				$bucket = gmdate( 'Y-m-d H:00:00', $ts );
				$row    = $indexed[ $bucket ] ?? array();
				$label  = wp_date( 'H:00', $ts );

				$points[] = array(
					'bucket'          => $bucket,
					'label'           => is_string( $label ) ? $label : gmdate( 'H:00', $ts ),
					'total_hits'      => (int) ( $row['total_hits'] ?? 0 ),
					'bot_hits'        => (int) ( $row['bot_hits'] ?? 0 ),
					'blocked_hits'    => (int) ( $row['blocked_hits'] ?? 0 ),
					'search_hits'     => (int) ( $row['search_hits'] ?? 0 ),
					'login_hits'      => (int) ( $row['login_hits'] ?? 0 ),
					'xmlrpc_hits'     => (int) ( $row['xmlrpc_hits'] ?? 0 ),
					'woo_filter_hits' => (int) ( $row['woo_filter_hits'] ?? 0 ),
					'ajax_hits'       => (int) ( $row['ajax_hits'] ?? 0 ),
					'sample_count'    => (int) ( $row['sample_count'] ?? 0 ),
					'avg_php_ms'      => round( (float) ( $row['avg_php_ms'] ?? 0 ), 1 ),
					'peak_ram_mb'     => round( ( (int) ( $row['peak_ram_kb'] ?? 0 ) ) / 1024, 1 ),
					'avg_sql_count'   => round( (float) ( $row['avg_sql_count'] ?? 0 ), 1 ),
				);
			}
		} else {
			$daily = array();
			for ( $d = 6; $d >= 0; --$d ) {
				$day_ts = time() - ( $d * DAY_IN_SECONDS );
				$key    = wp_date( 'Y-m-d', $day_ts );
				$key    = is_string( $key ) ? $key : gmdate( 'Y-m-d', $day_ts );
				$lbl    = wp_date( 'm-d', $day_ts );

				$daily[ $key ] = array(
					'bucket'          => $key,
					'label'           => is_string( $lbl ) ? $lbl : $key,
					'total_hits'      => 0,
					'bot_hits'        => 0,
					'blocked_hits'    => 0,
					'search_hits'     => 0,
					'login_hits'      => 0,
					'xmlrpc_hits'     => 0,
					'woo_filter_hits' => 0,
					'ajax_hits'       => 0,
					'sample_count'    => 0,
					'php_weighted'    => 0.0,
					'sql_weighted'    => 0.0,
					'peak_ram_kb'     => 0,
				);
			}

			foreach ( $rows as $row ) {
				$ts  = strtotime( (string) $row['hour_bucket'] . ' UTC' );
				$key = false !== $ts ? wp_date( 'Y-m-d', $ts ) : '';
				if ( ! is_string( $key ) || ! isset( $daily[ $key ] ) ) {
					continue;
				}

				$sc                                 = (int) ( $row['sample_count'] ?? 0 );
				$daily[ $key ]['total_hits']       += (int) ( $row['total_hits'] ?? 0 );
				$daily[ $key ]['bot_hits']         += (int) ( $row['bot_hits'] ?? 0 );
				$daily[ $key ]['blocked_hits']     += (int) ( $row['blocked_hits'] ?? 0 );
				$daily[ $key ]['search_hits']      += (int) ( $row['search_hits'] ?? 0 );
				$daily[ $key ]['login_hits']       += (int) ( $row['login_hits'] ?? 0 );
				$daily[ $key ]['xmlrpc_hits']      += (int) ( $row['xmlrpc_hits'] ?? 0 );
				$daily[ $key ]['woo_filter_hits']  += (int) ( $row['woo_filter_hits'] ?? 0 );
				$daily[ $key ]['ajax_hits']        += (int) ( $row['ajax_hits'] ?? 0 );
				$daily[ $key ]['sample_count']     += $sc;
				$daily[ $key ]['php_weighted']     += ( (float) ( $row['avg_php_ms'] ?? 0 ) ) * $sc;
				$daily[ $key ]['sql_weighted']     += ( (float) ( $row['avg_sql_count'] ?? 0 ) ) * $sc;
				$daily[ $key ]['peak_ram_kb']       = max( $daily[ $key ]['peak_ram_kb'], (int) ( $row['peak_ram_kb'] ?? 0 ) );
			}

			foreach ( $daily as $item ) {
				$sc       = $item['sample_count'];
				$points[] = array(
					'bucket'          => $item['bucket'],
					'label'           => $item['label'],
					'total_hits'      => $item['total_hits'],
					'bot_hits'        => $item['bot_hits'],
					'blocked_hits'    => $item['blocked_hits'],
					'search_hits'     => $item['search_hits'],
					'login_hits'      => $item['login_hits'],
					'xmlrpc_hits'     => $item['xmlrpc_hits'],
					'woo_filter_hits' => $item['woo_filter_hits'],
					'ajax_hits'       => $item['ajax_hits'],
					'sample_count'    => $sc,
					'avg_php_ms'      => $sc > 0 ? round( $item['php_weighted'] / $sc, 1 ) : 0.0,
					'peak_ram_mb'     => round( $item['peak_ram_kb'] / 1024, 1 ),
					'avg_sql_count'   => $sc > 0 ? round( $item['sql_weighted'] / $sc, 1 ) : 0.0,
				);
			}
		}

		$summary = $this->summarize_points( $points );
		$result  = array(
			'range'    => $safe_range,
			'has_data' => ( $summary['total_hits'] > 0 || $summary['sample_count'] > 0 ),
			'summary'  => $summary,
			'points'   => $points,
		);

		wp_cache_set( $cache_key, $result, self::CACHE_GROUP, 60 );

		return $result;
	}

	/**
	 * Deletes hourly metric rows older than 14 days.
	 *
	 * @return int Number of deleted rows.
	 */
	public function prune_old_metrics(): int {
		global $wpdb;

		if ( ! Migrator::table_exists( 'metrics_hourly' ) ) {
			return 0;
		}

		$table  = Migrator::get_table_name( 'metrics_hourly' );
		$cutoff = gmdate( 'Y-m-d H:00:00', time() - ( self::RETENTION_DAYS * DAY_IN_SECONDS ) );

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Scheduled 14-day retention pruning of custom metrics table.
		$deleted = $wpdb->query(
			$wpdb->prepare(
				'DELETE FROM %i WHERE hour_bucket < %s',
				$table,
				$cutoff
			)
		);

		$this->invalidate_cache();

		return is_int( $deleted ) ? $deleted : 0;
	}

	/**
	 * Fetches raw hourly rows since the given UTC datetime cutoff.
	 *
	 * @param string $cutoff UTC datetime string (Y-m-d H:00:00).
	 * @return array<int, array<string, mixed>>
	 */
	private function fetch_rows_since( string $cutoff ): array {
		global $wpdb;

		if ( ! Migrator::table_exists( 'metrics_hourly' ) ) {
			return array();
		}

		$table = Migrator::get_table_name( 'metrics_hourly' );

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Cached by caller get_series() via wp_cache_get/wp_cache_set.
		$rows = $wpdb->get_results(
			$wpdb->prepare(
				'SELECT hour_bucket, total_hits, bot_hits, blocked_hits, search_hits, login_hits, xmlrpc_hits, woo_filter_hits, ajax_hits, sample_count, avg_php_ms, peak_ram_kb, avg_sql_count FROM %i WHERE hour_bucket >= %s ORDER BY hour_bucket ASC',
				$table,
				$cutoff
			),
			ARRAY_A
		);

		return is_array( $rows ) ? $rows : array();
	}

	/**
	 * Aggregates totals and averages across chart series points.
	 *
	 * @param array<int, array<string, mixed>> $points Time series points.
	 * @return array<string, mixed>
	 */
	private function summarize_points( array $points ): array {
		$totals = array(
			'total_hits'      => 0,
			'bot_hits'        => 0,
			'blocked_hits'    => 0,
			'search_hits'     => 0,
			'login_hits'      => 0,
			'xmlrpc_hits'     => 0,
			'woo_filter_hits' => 0,
			'ajax_hits'       => 0,
			'sample_count'    => 0,
			'avg_php_ms'      => 0.0,
			'peak_ram_mb'     => 0.0,
			'avg_sql_count'   => 0.0,
		);

		$php_sum = 0.0;
		$sql_sum = 0.0;

		foreach ( $points as $pt ) {
			$sc                         = (int) $pt['sample_count'];
			$totals['total_hits']      += (int) $pt['total_hits'];
			$totals['bot_hits']        += (int) $pt['bot_hits'];
			$totals['blocked_hits']    += (int) $pt['blocked_hits'];
			$totals['search_hits']     += (int) $pt['search_hits'];
			$totals['login_hits']      += (int) $pt['login_hits'];
			$totals['xmlrpc_hits']     += (int) $pt['xmlrpc_hits'];
			$totals['woo_filter_hits'] += (int) $pt['woo_filter_hits'];
			$totals['ajax_hits']       += (int) $pt['ajax_hits'];
			$totals['sample_count']    += $sc;
			$php_sum                   += ( (float) $pt['avg_php_ms'] ) * $sc;
			$sql_sum                   += ( (float) $pt['avg_sql_count'] ) * $sc;
			$totals['peak_ram_mb']      = max( $totals['peak_ram_mb'], (float) $pt['peak_ram_mb'] );
		}

		if ( $totals['sample_count'] > 0 ) {
			$totals['avg_php_ms']    = round( $php_sum / $totals['sample_count'], 1 );
			$totals['avg_sql_count'] = round( $sql_sum / $totals['sample_count'], 1 );
		}

		return $totals;
	}

	/**
	 * Invalidates cached series data after upserts or pruning.
	 *
	 * @return void
	 */
	public function invalidate_cache(): void {
		wp_cache_delete( 'series_24h', self::CACHE_GROUP );
		wp_cache_delete( 'series_7d', self::CACHE_GROUP );
	}
}
