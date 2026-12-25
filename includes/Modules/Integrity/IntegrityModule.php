<?php
/**
 * Integrity Watchdog Module ("Сторож целостности") — Sprint 4 security integrity monitoring.
 * Loaded strictly on demand when pulseinspector_settings['modules']['integrity'] is true.
 *
 * @package PulseInspector\Modules\Integrity
 */

namespace PulseInspector\Modules\Integrity;

use PulseInspector\Core\Activator;
use PulseInspector\Core\ModuleInterface;
use PulseInspector\Core\Plugin;

defined( 'ABSPATH' ) || exit;

/**
 * Class IntegrityModule
 */
final class IntegrityModule implements ModuleInterface {

	/**
	 * WP-Cron hook for daily integrity scan.
	 *
	 * @var string
	 */
	public const CRON_HOOK = 'pulseinspector_integrity_daily_scan';

	/**
	 * Snapshot key inside pulseinspector_last_snapshot.
	 *
	 * @var string
	 */
	public const SNAPSHOT_KEY = 'integrity_report';

	/**
	 * Core plugin reference when booted.
	 *
	 * @var Plugin|null
	 */
	private ?Plugin $plugin = null;

	/**
	 * Returns the unique module slug.
	 *
	 * @return string
	 */
	public function get_slug(): string {
		return 'integrity';
	}

	/**
	 * Returns the human-readable module name.
	 *
	 * @return string
	 */
	public function get_name(): string {
		return __( 'Integrity Watchdog', 'pulseinspector' );
	}

	/**
	 * Integrity Watchdog starts disabled until enabled by the administrator (true modularity).
	 *
	 * @return bool
	 */
	public function is_default_enabled(): bool {
		return false;
	}

	/**
	 * Boots daily cron, admin cron check, and SafeRollback .htaccess baseline sync hook.
	 *
	 * @param Plugin $plugin Core plugin container.
	 * @return void
	 */
	public function boot( Plugin $plugin ): void {
		$this->plugin = $plugin;

		add_action( self::CRON_HOOK, array( $this, 'run_scheduled_scan' ) );
		add_action( 'pulseinspector_htaccess_updated', array( $this, 'handle_htaccess_updated' ) );

		if ( is_admin() ) {
			add_action( 'admin_init', array( $this, 'ensure_cron_scheduled' ) );
		}
	}

	/**
	 * Ensures daily Integrity Watchdog cron is scheduled while the module is active.
	 *
	 * @return void
	 */
	public function ensure_cron_scheduled(): void {
		if ( ! wp_next_scheduled( self::CRON_HOOK ) ) {
			wp_schedule_event( time() + DAY_IN_SECONDS, 'daily', self::CRON_HOOK );
		}
	}

	/**
	 * Runs the daily scheduled integrity scan via WP-Cron.
	 *
	 * @return void
	 */
	public function run_scheduled_scan(): void {
		if ( null === $this->plugin ) {
			return;
		}
		self::run_full_scan( $this->plugin, false, true );
	}

	/**
	 * Keeps the .htaccess baseline synchronized when SafeRollback confirms, rolls back, or removes rules.
	 * Prevents Integrity Watchdog from raising a false alarm on PulseInspector Shield's own changes.
	 *
	 * @return void
	 */
	public function handle_htaccess_updated(): void {
		$watcher = new CriticalFilesWatcher();
		$watcher->sync_htaccess_baseline();

		// Refresh the critical_files block in the cached report if a report already exists.
		$cached = self::get_cached_report();
		if ( is_array( $cached ) ) {
			$cached['critical_files'] = $watcher->scan();
			$summary                  = self::summarize_report( $cached );
			$cached['overall_status'] = $summary['overall_status'];
			$cached['alert_count']    = $summary['alert_count'];
			$cached['warning_count']  = $summary['warning_count'];
			self::store_report( $cached );
		}
	}

	/**
	 * Enables Integrity Watchdog, schedules daily cron, and executes an initial baseline scan.
	 *
	 * @param Plugin $plugin Core plugin container.
	 * @return array<string, mixed> Initial scan report.
	 */
	public static function enable( Plugin $plugin ): array {
		$settings                         = Plugin::get_settings();
		$settings['modules']['integrity'] = true;
		Plugin::save_settings( $settings );

		if ( ! wp_next_scheduled( self::CRON_HOOK ) ) {
			wp_schedule_event( time() + DAY_IN_SECONDS, 'daily', self::CRON_HOOK );
		}

		$plugin->get_logger()->log(
			'info',
			'integrity',
			'integrity_enabled',
			'Integrity Watchdog module enabled.'
		);

		return self::run_full_scan( $plugin, false, true );
	}

	/**
	 * Disables Integrity Watchdog cleanly and unschedules its daily cron event.
	 *
	 * @param Plugin $plugin Core plugin container.
	 * @return void
	 */
	public static function disable( Plugin $plugin ): void {
		$settings                         = Plugin::get_settings();
		$settings['modules']['integrity'] = false;
		Plugin::save_settings( $settings );

		wp_clear_scheduled_hook( self::CRON_HOOK );

		$plugin->get_logger()->log(
			'info',
			'integrity',
			'integrity_disabled',
			'Integrity Watchdog module disabled.'
		);
	}

	/**
	 * Executes all 5 Integrity Watchdog checks and persists the snapshot in pulseinspector_last_snapshot.
	 *
	 * @param Plugin $plugin             Core plugin container.
	 * @param bool   $force_core_refresh Whether to bypass cached WP.org core checksums.
	 * @param bool   $log_event          Whether to write a summary entry to Core Event Log.
	 * @return array<string, mixed>
	 */
	public static function run_full_scan( Plugin $plugin, bool $force_core_refresh = false, bool $log_event = true ): array {
		$core_checker     = new CoreChecksumsChecker();
		$critical_watcher = new CriticalFilesWatcher();
		$uploads_scanner  = new UploadsScanner();
		$admin_watcher    = new AdminWatcher();

		$report = array(
			'scanned_at'     => time(),
			'core_checksums' => $core_checker->check( $force_core_refresh ),
			'critical_files' => $critical_watcher->scan(),
			'uploads_php'    => $uploads_scanner->scan(),
			'admins'         => $admin_watcher->check(),
			'php_directives' => self::check_php_directives(),
		);

		$summary                  = self::summarize_report( $report );
		$report['overall_status'] = $summary['overall_status'];
		$report['alert_count']    = $summary['alert_count'];
		$report['warning_count']  = $summary['warning_count'];

		self::store_report( $report );

		if ( $log_event ) {
			if ( $summary['alert_count'] > 0 ) {
				$plugin->get_logger()->log(
					'warning',
					'integrity',
					'integrity_scan_alert',
					sprintf( 'Integrity Watchdog scan detected %d issue(s).', (int) $summary['alert_count'] ),
					array(
						'alert_count' => (int) $summary['alert_count'],
					)
				);
			} else {
				$plugin->get_logger()->log(
					'info',
					'integrity',
					'integrity_scan_clean',
					'Integrity Watchdog scan completed with no security issues.'
				);
			}
		}

		return $report;
	}

	/**
	 * Accepts current on-disk critical file hash(es) as the new baseline and refreshes the report.
	 *
	 * @param Plugin      $plugin   Core plugin container.
	 * @param string|null $file_key Specific file key (.htaccess, wp-config.php, index.php) or null for all.
	 * @return array<string, mixed>
	 */
	public static function accept_file_baseline( Plugin $plugin, ?string $file_key = null ): array {
		$watcher = new CriticalFilesWatcher();
		$updated = $watcher->accept_baseline( $file_key );

		if ( ! empty( $updated ) ) {
			$plugin->get_logger()->log(
				'info',
				'integrity',
				'integrity_baseline_accepted',
				sprintf( 'Accepted new Integrity Watchdog baseline for: %s.', implode( ', ', $updated ) ),
				array(
					'files' => implode( ', ', $updated ),
				)
			);
		}

		$report = self::get_cached_report();
		if ( is_array( $report ) ) {
			$report['critical_files'] = $watcher->scan();
			$summary                  = self::summarize_report( $report );
			$report['overall_status'] = $summary['overall_status'];
			$report['alert_count']    = $summary['alert_count'];
			$report['warning_count']  = $summary['warning_count'];
			self::store_report( $report );
		} else {
			$report = self::run_full_scan( $plugin, false, false );
		}

		return array(
			'updated' => $updated,
			'report'  => $report,
		);
	}

	/**
	 * Approves the current administrator roster as the trusted baseline and refreshes the report.
	 *
	 * @param Plugin $plugin Core plugin container.
	 * @return array<string, mixed>
	 */
	public static function approve_admins_baseline( Plugin $plugin ): array {
		$watcher  = new AdminWatcher();
		$approved = $watcher->approve_current_admins();

		$plugin->get_logger()->log(
			'info',
			'integrity',
			'integrity_admins_approved',
			sprintf( 'Approved current administrator roster (%d account(s)).', count( $approved ) ),
			array(
				'count' => count( $approved ),
			)
		);

		$report = self::get_cached_report();
		if ( is_array( $report ) ) {
			$report['admins']         = $watcher->check();
			$summary                  = self::summarize_report( $report );
			$report['overall_status'] = $summary['overall_status'];
			$report['alert_count']    = $summary['alert_count'];
			$report['warning_count']  = $summary['warning_count'];
			self::store_report( $report );
		} else {
			$report = self::run_full_scan( $plugin, false, false );
		}

		return array(
			'approved' => $approved,
			'report'   => $report,
		);
	}

	/**
	 * Checks dangerous PHP ini directives (auto_prepend_file and auto_append_file).
	 *
	 * @return array<string, mixed>
	 */
	public static function check_php_directives(): array {
		$prepend = trim( (string) ini_get( 'auto_prepend_file' ) );
		$append  = trim( (string) ini_get( 'auto_append_file' ) );

		// Ignore PHP's literal "none" string if configured by a host template.
		if ( 'none' === strtolower( $prepend ) ) {
			$prepend = '';
		}
		if ( 'none' === strtolower( $append ) ) {
			$append = '';
		}

		$has_prepend = '' !== $prepend;
		$has_append  = '' !== $append;

		// Show only basename for safety if the file is outside ABSPATH, keeping paths compact.
		return array(
			'status'             => ( $has_prepend || $has_append ) ? 'err' : 'ok',
			'auto_prepend_set'   => $has_prepend,
			'auto_append_set'    => $has_append,
			'auto_prepend_value' => $has_prepend ? basename( $prepend ) : '',
			'auto_append_value'  => $has_append ? basename( $append ) : '',
			'checked_at'         => time(),
		);
	}

	/**
	 * Returns the last cached Integrity Watchdog report from pulseinspector_last_snapshot, or null if never scanned.
	 *
	 * @return array<string, mixed>|null
	 */
	public static function get_cached_report(): ?array {
		$snapshot = get_option( Activator::OPTION_LAST_SNAPSHOT, array() );
		if ( ! is_array( $snapshot ) || empty( $snapshot[ self::SNAPSHOT_KEY ] ) || ! is_array( $snapshot[ self::SNAPSHOT_KEY ] ) ) {
			return null;
		}

		return $snapshot[ self::SNAPSHOT_KEY ];
	}

	/**
	 * Persists the integrity report inside pulseinspector_last_snapshot without clobbering other snapshot keys.
	 *
	 * @param array<string, mixed> $report Scan report.
	 * @return void
	 */
	private static function store_report( array $report ): void {
		$snapshot = get_option( Activator::OPTION_LAST_SNAPSHOT, array() );
		if ( ! is_array( $snapshot ) ) {
			$snapshot = array();
		}

		$snapshot[ self::SNAPSHOT_KEY ] = $report;
		update_option( Activator::OPTION_LAST_SNAPSHOT, $snapshot, false );
	}

	/**
	 * Computes overall traffic-light status and alert/warning counts across all 5 integrity blocks.
	 *
	 * @param array<string, mixed> $report Full or partial integrity report.
	 * @return array<string, mixed>
	 */
	private static function summarize_report( array $report ): array {
		$alerts   = 0;
		$warnings = 0;

		$core = isset( $report['core_checksums'] ) && is_array( $report['core_checksums'] ) ? $report['core_checksums'] : array();
		if ( 'err' === (string) ( $core['status'] ?? '' ) ) {
			$alerts += max( 1, (int) ( $core['modified_total'] ?? 0 ) + (int) ( $core['missing_total'] ?? 0 ) );
		} elseif ( 'warn' === (string) ( $core['status'] ?? '' ) ) {
			++$warnings;
		}

		$critical = isset( $report['critical_files'] ) && is_array( $report['critical_files'] ) ? $report['critical_files'] : array();
		$alerts  += (int) ( $critical['modified_count'] ?? 0 );
		$alerts  += (int) ( $critical['missing_count'] ?? 0 );
		$alerts  += (int) ( $critical['perm_err_count'] ?? 0 );
		$warnings += (int) ( $critical['perm_warn_count'] ?? 0 );

		$uploads = isset( $report['uploads_php'] ) && is_array( $report['uploads_php'] ) ? $report['uploads_php'] : array();
		if ( (int) ( $uploads['found_total'] ?? 0 ) > 0 ) {
			$alerts += (int) $uploads['found_total'];
		} elseif ( 'warn' === (string) ( $uploads['status'] ?? '' ) ) {
			++$warnings;
		}

		$admins = isset( $report['admins'] ) && is_array( $report['admins'] ) ? $report['admins'] : array();
		if ( ! empty( $admins['new_admins'] ) && is_array( $admins['new_admins'] ) ) {
			$alerts += count( $admins['new_admins'] );
		}

		$php_dir = isset( $report['php_directives'] ) && is_array( $report['php_directives'] ) ? $report['php_directives'] : array();
		if ( ! empty( $php_dir['auto_prepend_set'] ) ) {
			++$alerts;
		}
		if ( ! empty( $php_dir['auto_append_set'] ) ) {
			++$alerts;
		}

		$overall = 'ok';
		if ( $alerts > 0 ) {
			$overall = 'err';
		} elseif ( $warnings > 0 ) {
			$overall = 'warn';
		}

		return array(
			'overall_status' => $overall,
			'alert_count'    => $alerts,
			'warning_count'  => $warnings,
		);
	}
}
