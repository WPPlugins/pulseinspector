<?php
/**
 * Background & Database auditor (Bucket 3) and lightweight Integrity Bridge (Bucket 4).
 * Results are cached in pulseinspector_last_snapshot['radar_audit'] (10-minute TTL) and updated hourly via cron.
 *
 * @package PulseInspector\Modules\Radar
 */

namespace PulseInspector\Modules\Radar;

use PulseInspector\Core\Activator;
use PulseInspector\Core\Logger;
use PulseInspector\Core\SafeRollback;

defined( 'ABSPATH' ) || exit;

/**
 * Class BackgroundAudit
 */
final class BackgroundAudit {

	/**
	 * WP-Cron hook for hourly background & DB audit.
	 *
	 * @var string
	 */
	public const CRON_HOOK = 'pulseinspector_radar_hourly_audit';

	/**
	 * Cache TTL in seconds inside pulseinspector_last_snapshot (10 minutes).
	 *
	 * @var int
	 */
	public const CACHE_TTL = 600;

	/**
	 * Autoload warning threshold in bytes (800 KB).
	 *
	 * @var int
	 */
	public const AUTOLOAD_WARN_BYTES = 819200;

	/**
	 * Autoload critical threshold in bytes (1 MB).
	 *
	 * @var int
	 */
	public const AUTOLOAD_CRIT_BYTES = 1048576;

	/**
	 * Logger service.
	 *
	 * @var Logger
	 */
	private Logger $logger;

	/**
	 * Metrics repository.
	 *
	 * @var MetricsRepository
	 */
	private MetricsRepository $repository;

	/**
	 * Constructor.
	 *
	 * @param Logger            $logger     Core logger instance.
	 * @param MetricsRepository $repository Metrics repository instance.
	 */
	public function __construct( Logger $logger, MetricsRepository $repository ) {
		$this->logger     = $logger;
		$this->repository = $repository;
	}

	/**
	 * Returns cached audit data from pulseinspector_last_snapshot or refreshes it when stale / forced.
	 *
	 * @param bool $force Whether to bypass the 10-minute cache TTL.
	 * @return array<string, mixed>
	 */
	public function get_audit( bool $force = false ): array {
		$snapshot = get_option( Activator::OPTION_LAST_SNAPSHOT, array() );
		if ( ! $force && is_array( $snapshot ) && ! empty( $snapshot['radar_audit'] ) && is_array( $snapshot['radar_audit'] ) ) {
			$cached     = $snapshot['radar_audit'];
			$checked_at = isset( $cached['checked_at'] ) ? (int) $cached['checked_at'] : 0;

			if ( $checked_at > 0 && ( time() - $checked_at ) < self::CACHE_TTL ) {
				return $cached;
			}
		}

		return $this->run( $force );
	}

	/**
	 * Executes Bucket 3 (autoload, wp-cron, Action Scheduler, admin-ajax) and Bucket 4 (Integrity Bridge),
	 * storing the result in pulseinspector_last_snapshot['radar_audit'].
	 *
	 * @param bool $log_event Whether to record a refresh event in {prefix}pulseinspector_events.
	 * @return array<string, mixed>
	 */
	public function run( bool $log_event = false ): array {
		$autoload         = $this->audit_autoload();
		$cron             = $this->audit_cron();
		$action_scheduler = $this->audit_action_scheduler();
		$series_24h       = $this->repository->get_series( '24h' );
		$ajax_hits_24h    = (int) ( $series_24h['summary']['ajax_hits'] ?? 0 );
		$total_hits_24h   = (int) ( $series_24h['summary']['total_hits'] ?? 0 );
		$integrity_bridge = $this->audit_integrity_bridge();

		$result = array(
			'checked_at'       => time(),
			'autoload'         => $autoload,
			'wp_cron'          => $cron,
			'action_scheduler' => $action_scheduler,
			'admin_ajax'       => array(
				'hits_24h'  => $ajax_hits_24h,
				'share_pct' => $total_hits_24h > 0 ? round( ( $ajax_hits_24h / $total_hits_24h ) * 100.0, 1 ) : 0.0,
				'status'    => $ajax_hits_24h > 2000 ? 'warn' : 'ok',
			),
			'integrity_bridge' => $integrity_bridge,
		);

		$snapshot = get_option( Activator::OPTION_LAST_SNAPSHOT, array() );
		if ( ! is_array( $snapshot ) ) {
			$snapshot = Activator::get_default_last_snapshot();
		}
		$snapshot['radar_audit'] = $result;
		update_option( Activator::OPTION_LAST_SNAPSHOT, $snapshot, false );

		if ( $log_event ) {
			$this->logger->log(
				'info',
				'radar',
				'radar_bg_audit',
				sprintf( 'Background & DB audit refreshed (autoload: %.1f KB).', (float) $autoload['total_kb'] ),
				array(
					'autoload_kb'   => (float) $autoload['total_kb'],
					'overdue_crons' => (int) $cron['overdue_count'],
				)
			);
		}

		return $result;
	}

	/**
	 * Audits total autoload weight and top-10 heaviest autoloaded options in wp_options.
	 *
	 * @return array<string, mixed>
	 */
	private function audit_autoload(): array {
		global $wpdb;

		$autoload_values = function_exists( 'wp_autoload_values_to_autoload' )
			? wp_autoload_values_to_autoload()
			: array( 'yes', 'on', 'auto-on', 'auto' );

		if ( ! is_array( $autoload_values ) || empty( $autoload_values ) ) {
			$autoload_values = array( 'yes', 'on', 'auto-on', 'auto' );
		}

		$placeholders = implode( ', ', array_fill( 0, count( $autoload_values ), '%s' ) );

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Cached in pulseinspector_last_snapshot (10-min TTL).
		$summary = $wpdb->get_row(
			$wpdb->prepare(
				// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare -- Safe fixed-count %s placeholder list from wp_autoload_values_to_autoload().
				"SELECT COUNT(*) AS opt_count, COALESCE(SUM(OCTET_LENGTH(option_value)), 0) AS total_bytes FROM %i WHERE autoload IN ({$placeholders})",
				array_merge( array( $wpdb->options ), array_values( $autoload_values ) )
			),
			ARRAY_A
		);

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Cached in pulseinspector_last_snapshot (10-min TTL).
		$top_rows = $wpdb->get_results(
			$wpdb->prepare(
				// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare -- Safe fixed-count %s placeholder list from wp_autoload_values_to_autoload().
				"SELECT option_name, OCTET_LENGTH(option_value) AS size_bytes FROM %i WHERE autoload IN ({$placeholders}) ORDER BY size_bytes DESC LIMIT 10",
				array_merge( array( $wpdb->options ), array_values( $autoload_values ) )
			),
			ARRAY_A
		);

		$total_bytes = is_array( $summary ) ? (int) ( $summary['total_bytes'] ?? 0 ) : 0;
		$opt_count   = is_array( $summary ) ? (int) ( $summary['opt_count'] ?? 0 ) : 0;
		$total_kb    = round( $total_bytes / 1024, 1 );

		$status = 'ok';
		if ( $total_bytes >= self::AUTOLOAD_CRIT_BYTES ) {
			$status = 'err';
		} elseif ( $total_bytes >= self::AUTOLOAD_WARN_BYTES ) {
			$status = 'warn';
		}

		$top = array();
		if ( is_array( $top_rows ) ) {
			foreach ( $top_rows as $row ) {
				$bytes = (int) ( $row['size_bytes'] ?? 0 );
				$top[] = array(
					'name'    => (string) ( $row['option_name'] ?? '' ),
					'bytes'   => $bytes,
					'size_kb' => round( $bytes / 1024, 1 ),
				);
			}
		}

		return array(
			'status'      => $status,
			'total_bytes' => $total_bytes,
			'total_kb'    => $total_kb,
			'opt_count'   => $opt_count,
			'top_options' => $top,
		);
	}

	/**
	 * Counts overdue WP-Cron events (more than 5 minutes behind schedule).
	 *
	 * @return array<string, mixed>
	 */
	private function audit_cron(): array {
		$crons         = function_exists( '_get_cron_array' ) ? _get_cron_array() : get_option( 'cron', array() );
		$now           = time();
		$grace         = 300;
		$total_events  = 0;
		$overdue_count = 0;
		$overdue_hooks = array();

		if ( is_array( $crons ) ) {
			foreach ( $crons as $timestamp => $hooks ) {
				if ( ! is_numeric( $timestamp ) || ! is_array( $hooks ) ) {
					continue;
				}
				$ts = (int) $timestamp;
				foreach ( $hooks as $hook_name => $instances ) {
					$cnt           = is_array( $instances ) ? count( $instances ) : 1;
					$total_events += $cnt;
					if ( $ts < ( $now - $grace ) ) {
						$overdue_count += $cnt;
						if ( count( $overdue_hooks ) < 5 && is_string( $hook_name ) && ! in_array( $hook_name, $overdue_hooks, true ) ) {
							$overdue_hooks[] = sanitize_text_field( $hook_name );
						}
					}
				}
			}
		}

		$status = 'ok';
		if ( $overdue_count > 5 ) {
			$status = 'err';
		} elseif ( $overdue_count > 0 ) {
			$status = 'warn';
		}

		return array(
			'status'        => $status,
			'total_events'  => $total_events,
			'overdue_count' => $overdue_count,
			'overdue_hooks' => $overdue_hooks,
		);
	}

	/**
	 * Audits WooCommerce Action Scheduler queue if the table exists.
	 *
	 * @return array<string, mixed>
	 */
	private function audit_action_scheduler(): array {
		global $wpdb;

		$as_table = $wpdb->prefix . 'actionscheduler_actions';

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Checking optional Action Scheduler table inside 10-min cached audit.
		$exists = $wpdb->get_var(
			$wpdb->prepare(
				'SELECT TABLE_NAME FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = %s LIMIT 1',
				$as_table
			)
		);

		if ( $exists !== $as_table ) {
			return array(
				'available'   => false,
				'status'      => 'neutral',
				'pending'     => 0,
				'failed'      => 0,
				'in_progress' => 0,
				'overdue'     => 0,
			);
		}

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Counting Action Scheduler queue states inside 10-min cached audit.
		$rows = $wpdb->get_results(
			$wpdb->prepare(
				'SELECT status, COUNT(*) AS cnt FROM %i GROUP BY status',
				$as_table
			),
			ARRAY_A
		);

		$counts = array(
			'pending'     => 0,
			'failed'      => 0,
			'in-progress' => 0,
		);

		if ( is_array( $rows ) ) {
			foreach ( $rows as $row ) {
				$st = isset( $row['status'] ) ? (string) $row['status'] : '';
				if ( isset( $counts[ $st ] ) ) {
					$counts[ $st ] = (int) ( $row['cnt'] ?? 0 );
				}
			}
		}

		$cutoff = gmdate( 'Y-m-d H:i:s', time() - ( 15 * MINUTE_IN_SECONDS ) );

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Counting overdue Action Scheduler jobs inside 10-min cached audit.
		$overdue = (int) $wpdb->get_var(
			$wpdb->prepare(
				'SELECT COUNT(*) FROM %i WHERE status = %s AND scheduled_date_gmt < %s',
				$as_table,
				'pending',
				$cutoff
			)
		);

		$status = 'ok';
		if ( $overdue > 50 || $counts['failed'] > 100 ) {
			$status = 'err';
		} elseif ( $overdue > 10 || $counts['failed'] > 20 ) {
			$status = 'warn';
		}

		return array(
			'available'   => true,
			'status'      => $status,
			'pending'     => $counts['pending'],
			'failed'      => $counts['failed'],
			'in_progress' => $counts['in-progress'],
			'overdue'     => $overdue,
		);
	}

	/**
	 * Lightweight Bucket 4 Integrity Bridge (wp-config.php, .htaccess, admin account count).
	 * Full SHA-256 core checksums & uploads PHP audit will arrive in Sprint 4 (Integrity module).
	 *
	 * @return array<string, mixed>
	 */
	private function audit_integrity_bridge(): array {
		$real_abspath = realpath( ABSPATH );
		$wp_config_ok = false;
		$wp_cfg_perms = '';
		$wp_cfg_level = 'ok';

		if ( false !== $real_abspath ) {
			$base = rtrim( $real_abspath, '/\\' ) . DIRECTORY_SEPARATOR;
			$cfg  = $base . 'wp-config.php';
			if ( is_file( $cfg ) && ! is_link( $cfg ) ) {
				$real_cfg = realpath( $cfg );
				if ( false !== $real_cfg && 0 === strpos( $real_cfg, $base ) ) {
					$wp_config_ok = true;
					$perms        = fileperms( $real_cfg );
					if ( false !== $perms ) {
						$mode         = $perms & 0777;
						$wp_cfg_perms = substr( sprintf( '%04o', $mode ), -4 );
						if ( 0 !== ( $mode & 0002 ) ) {
							$wp_cfg_level = 'err';
						} elseif ( 0 !== ( $mode & 0020 ) ) {
							$wp_cfg_level = 'warn';
						}
					}
				}
			} elseif ( is_file( dirname( $base ) . DIRECTORY_SEPARATOR . 'wp-config.php' ) ) {
				$wp_config_ok = true;
				$wp_cfg_perms = 'parent';
			}
		}

		$ht_path  = SafeRollback::get_validated_htaccess_path();
		$ht_ok    = ( null !== $ht_path && is_file( $ht_path ) );
		$ht_perms = '';
		if ( $ht_ok && null !== $ht_path ) {
			$perms = fileperms( $ht_path );
			if ( false !== $perms ) {
				$ht_perms = substr( sprintf( '%04o', $perms & 0777 ), -4 );
			}
		}

		$user_counts = count_users();
		$admin_count = isset( $user_counts['avail_roles']['administrator'] )
			? (int) $user_counts['avail_roles']['administrator']
			: 0;

		$overall = 'ok';
		if ( 'err' === $wp_cfg_level ) {
			$overall = 'err';
		} elseif ( 'warn' === $wp_cfg_level || ! $wp_config_ok || ! $ht_ok ) {
			$overall = 'warn';
		}

		return array(
			'status'                => $overall,
			'wp_config_present'     => $wp_config_ok,
			'wp_config_perms'       => $wp_cfg_perms,
			'wp_config_perms_level' => $wp_cfg_level,
			'htaccess_present'      => $ht_ok,
			'htaccess_perms'        => $ht_perms,
			'admin_count'           => $admin_count,
		);
	}
}
