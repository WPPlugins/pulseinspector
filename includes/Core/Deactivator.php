<?php
/**
 * Plugin deactivation handler.
 *
 * @package PulseInspector\Core
 */

namespace PulseInspector\Core;

defined( 'ABSPATH' ) || exit;

/**
 * Class Deactivator
 */
final class Deactivator {

	/**
	 * Runs on plugin deactivation.
	 * Unschedules cron events and reverts any unconfirmed pending SafeRollback changes.
	 *
	 * @return void
	 */
	public static function deactivate(): void {
		wp_clear_scheduled_hook( Logger::CRON_HOOK );
		wp_clear_scheduled_hook( SafeRollback::CRON_HOOK );
		wp_clear_scheduled_hook( 'pulseinspector_radar_hourly_audit' );
		wp_clear_scheduled_hook( 'pulseinspector_prune_metrics' );
		wp_clear_scheduled_hook( 'pulseinspector_integrity_daily_scan' );

		$logger        = new Logger();
		$safe_rollback = new SafeRollback( $logger );
		$state         = $safe_rollback->get_state();

		if ( isset( $state['status'] ) && 'pending_confirmation' === $state['status'] ) {
			$safe_rollback->rollback( 'plugin_deactivated' );
		}

		if ( Migrator::table_exists( 'events' ) ) {
			$logger->log(
				'info',
				'core',
				'plugin_deactivated',
				'PulseInspector plugin deactivated.'
			);
		}
	}
}
