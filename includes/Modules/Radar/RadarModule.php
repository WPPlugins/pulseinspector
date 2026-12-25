<?php
/**
 * Load Radar Module ("Радар нагрузки") — 4-bucket shared-hosting telemetry & diagnostics.
 * Loaded strictly on demand when pulseinspector_settings['modules']['radar'] is true.
 *
 * @package PulseInspector\Modules\Radar
 */

namespace PulseInspector\Modules\Radar;

use PulseInspector\Core\ModuleInterface;
use PulseInspector\Core\Plugin;

defined( 'ABSPATH' ) || exit;

/**
 * Class RadarModule
 */
final class RadarModule implements ModuleInterface {

	/**
	 * Metrics repository.
	 *
	 * @var MetricsRepository|null
	 */
	private ?MetricsRepository $repository = null;

	/**
	 * Traffic collector.
	 *
	 * @var TrafficCollector|null
	 */
	private ?TrafficCollector $collector = null;

	/**
	 * Background & DB auditor.
	 *
	 * @var BackgroundAudit|null
	 */
	private ?BackgroundAudit $audit = null;

	/**
	 * Returns the unique module slug.
	 *
	 * @return string
	 */
	public function get_slug(): string {
		return 'radar';
	}

	/**
	 * Returns the human-readable module name.
	 *
	 * @return string
	 */
	public function get_name(): string {
		return __( 'Load Radar', 'pulseinspector' );
	}

	/**
	 * Radar starts disabled until enabled by the administrator (true modularity).
	 *
	 * @return bool
	 */
	public function is_default_enabled(): bool {
		return false;
	}

	/**
	 * Boots the Load Radar collectors and scheduled cron hooks.
	 *
	 * @param Plugin $plugin Core plugin container.
	 * @return void
	 */
	public function boot( Plugin $plugin ): void {
		$this->repository = new MetricsRepository();
		$this->collector  = new TrafficCollector( $this->repository );
		$this->audit      = new BackgroundAudit( $plugin->get_logger(), $this->repository );

		$this->collector->register_hooks();

		add_action( BackgroundAudit::CRON_HOOK, array( $this, 'run_hourly_cron' ) );
		add_action( MetricsRepository::PRUNE_CRON_HOOK, array( $this->repository, 'prune_old_metrics' ) );

		if ( is_admin() ) {
			add_action( 'admin_init', array( $this, 'ensure_crons_scheduled' ) );
		}
	}

	/**
	 * Runs hourly cron: flushes pending traffic buffer and refreshes Bucket 3 & 4 snapshot.
	 *
	 * @return void
	 */
	public function run_hourly_cron(): void {
		if ( null !== $this->collector ) {
			$this->collector->flush_buffer();
		}
		if ( null !== $this->audit ) {
			$this->audit->run( false );
		}
	}

	/**
	 * Ensures Radar's hourly audit and daily 14-day rotation crons are scheduled while active.
	 *
	 * @return void
	 */
	public function ensure_crons_scheduled(): void {
		if ( ! wp_next_scheduled( BackgroundAudit::CRON_HOOK ) ) {
			wp_schedule_event( time() + HOUR_IN_SECONDS, 'hourly', BackgroundAudit::CRON_HOOK );
		}
		if ( ! wp_next_scheduled( MetricsRepository::PRUNE_CRON_HOOK ) ) {
			wp_schedule_event( time() + DAY_IN_SECONDS, 'daily', MetricsRepository::PRUNE_CRON_HOOK );
		}
	}

	/**
	 * Enables Load Radar in pulseinspector_settings, schedules crons, and runs initial audit snapshot.
	 *
	 * @param Plugin $plugin Core plugin container.
	 * @return void
	 */
	public static function enable( Plugin $plugin ): void {
		$settings                      = Plugin::get_settings();
		$settings['modules']['radar']  = true;
		Plugin::save_settings( $settings );

		if ( ! wp_next_scheduled( BackgroundAudit::CRON_HOOK ) ) {
			wp_schedule_event( time() + HOUR_IN_SECONDS, 'hourly', BackgroundAudit::CRON_HOOK );
		}
		if ( ! wp_next_scheduled( MetricsRepository::PRUNE_CRON_HOOK ) ) {
			wp_schedule_event( time() + DAY_IN_SECONDS, 'daily', MetricsRepository::PRUNE_CRON_HOOK );
		}

		$repo  = new MetricsRepository();
		$audit = new BackgroundAudit( $plugin->get_logger(), $repo );
		$audit->run( false );

		$plugin->get_logger()->log(
			'info',
			'radar',
			'radar_enabled',
			'Load Radar module enabled.'
		);
	}

	/**
	 * Disables Load Radar cleanly and unschedules Radar cron events.
	 *
	 * @param Plugin $plugin Core plugin container.
	 * @return void
	 */
	public static function disable( Plugin $plugin ): void {
		$repo      = new MetricsRepository();
		$collector = new TrafficCollector( $repo );
		$collector->flush_buffer();

		$settings                     = Plugin::get_settings();
		$settings['modules']['radar'] = false;
		Plugin::save_settings( $settings );

		wp_clear_scheduled_hook( BackgroundAudit::CRON_HOOK );
		wp_clear_scheduled_hook( MetricsRepository::PRUNE_CRON_HOOK );

		$plugin->get_logger()->log(
			'info',
			'radar',
			'radar_disabled',
			'Load Radar module disabled.'
		);
	}

	/**
	 * Updates the passive 1-in-N sampling rate in pulseinspector_settings['radar']['sample_rate'].
	 *
	 * @param int $rate Sampling rate (1..500).
	 * @return int Clamped saved rate.
	 */
	public static function set_sample_rate( int $rate ): int {
		$safe     = max( 1, min( 500, $rate ) );
		$settings = Plugin::get_settings();

		$settings['radar']['sample_rate'] = $safe;
		Plugin::save_settings( $settings );

		return $safe;
	}
}
