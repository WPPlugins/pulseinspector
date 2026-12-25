<?php
/**
 * Health Dashboard ("Пульт здоровья") renderer for PulseInspector Sprint 3.
 * Renders traffic-light verdicts, local SVG chart containers, and all 4 Radar buckets.
 *
 * @package PulseInspector\Admin
 */

namespace PulseInspector\Admin;

use PulseInspector\Core\Plugin;
use PulseInspector\Modules\Integrity\IntegrityModule;
use PulseInspector\Modules\Radar\BackgroundAudit;
use PulseInspector\Modules\Radar\MetricsRepository;
use PulseInspector\Modules\Radar\PluginProfiler;
use PulseInspector\Modules\Radar\TrafficCollector;

defined( 'ABSPATH' ) || exit;

/**
 * Class HealthDashboardRenderer
 */
final class HealthDashboardRenderer {

	/**
	 * Core plugin container.
	 *
	 * @var Plugin
	 */
	private Plugin $plugin;

	/**
	 * Nonce action for admin POST handlers.
	 *
	 * @var string
	 */
	private string $nonce_action;

	/**
	 * Nonce field name for admin POST handlers.
	 *
	 * @var string
	 */
	private string $nonce_field;

	/**
	 * Constructor.
	 *
	 * @param Plugin $plugin       Core plugin container.
	 * @param string $nonce_action Nonce action name.
	 * @param string $nonce_field  Nonce field name.
	 */
	public function __construct( Plugin $plugin, string $nonce_action, string $nonce_field ) {
		$this->plugin       = $plugin;
		$this->nonce_action = $nonce_action;
		$this->nonce_field  = $nonce_field;
	}

	/**
	 * Collects current 24h series, Bucket 3/4 audit, plugin benchmark, and human-language verdicts.
	 *
	 * @param array<string, mixed> $env      Environment report.
	 * @param array<string, mixed> $rollback SafeRollback state.
	 * @param array<string, mixed> $settings Plugin settings.
	 * @return array<string, mixed>
	 */
	public function build_view_data( array $env, array $rollback, array $settings ): array {
		$radar_enabled = Plugin::is_module_enabled( 'radar' );
		$repo          = new MetricsRepository();

		if ( $radar_enabled ) {
			$collector = new TrafficCollector( $repo );
			$collector->flush_buffer();
		}

		$metrics_24h       = $repo->get_series( '24h' );
		$audit_svc         = new BackgroundAudit( $this->plugin->get_logger(), $repo );
		$audit             = $audit_svc->get_audit( false );
		$benchmark         = PluginProfiler::get_cached();
		$integrity_enabled = Plugin::is_module_enabled( 'integrity' );
		$integrity_report  = IntegrityModule::get_cached_report();
		$verdicts          = $this->build_verdicts( $env, $rollback, $settings, $audit, $radar_enabled, $integrity_report );

		return array(
			'radar_enabled'     => $radar_enabled,
			'metrics_24h'       => $metrics_24h,
			'audit'             => $audit,
			'benchmark'         => $benchmark,
			'integrity_enabled' => $integrity_enabled,
			'integrity_report'  => $integrity_report,
			'verdicts'          => $verdicts,
		);
	}

	/**
	 * Renders the complete Health Dashboard tab HTML.
	 *
	 * @param array<string, mixed> $view_data Data returned by build_view_data().
	 * @param array<string, mixed> $settings  Plugin settings.
	 * @return void
	 */
	public function render( array $view_data, array $settings ): void {
		$radar_enabled     = ! empty( $view_data['radar_enabled'] );
		$metrics_24h       = (array) $view_data['metrics_24h'];
		$summary           = isset( $metrics_24h['summary'] ) && is_array( $metrics_24h['summary'] ) ? $metrics_24h['summary'] : array();
		$audit             = (array) $view_data['audit'];
		$benchmark         = is_array( $view_data['benchmark'] ) ? $view_data['benchmark'] : null;
		$integrity_enabled = ! empty( $view_data['integrity_enabled'] );
		$integrity_report  = is_array( $view_data['integrity_report'] ?? null ) ? $view_data['integrity_report'] : null;
		$verdicts          = (array) $view_data['verdicts'];
		$sample_rate   = max( 1, min( 500, (int) ( $settings['radar']['sample_rate'] ?? 50 ) ) );

		$autoload = isset( $audit['autoload'] ) && is_array( $audit['autoload'] ) ? $audit['autoload'] : array();
		$wp_cron  = isset( $audit['wp_cron'] ) && is_array( $audit['wp_cron'] ) ? $audit['wp_cron'] : array();
		$as_queue = isset( $audit['action_scheduler'] ) && is_array( $audit['action_scheduler'] ) ? $audit['action_scheduler'] : array();
		$ajax     = isset( $audit['admin_ajax'] ) && is_array( $audit['admin_ajax'] ) ? $audit['admin_ajax'] : array();
		$bridge   = isset( $audit['integrity_bridge'] ) && is_array( $audit['integrity_bridge'] ) ? $audit['integrity_bridge'] : array();
		?>
		<div class="pulseinspector-card">
			<div class="pulseinspector-card-head">
				<div>
					<h2>
						<?php
						$this->render_label_with_tip(
							__( 'Health Verdicts & Quick Actions', 'pulseinspector' ),
							__( 'Translates server metrics into clear traffic-light verdicts with a concrete next step under each finding.', 'pulseinspector' )
						);
						?>
					</h2>
					<div class="pulseinspector-meta">
						<?php esc_html_e( 'Shared-hosting health overview across Edge Shield, Load Radar, Background/DB, and Integrity.', 'pulseinspector' ); ?>
					</div>
				</div>

				<div class="pulseinspector-radar-controls">
					<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" class="pulseinspector-inline-form">
						<input type="hidden" name="action" value="pulseinspector_toggle_radar" />
						<input type="hidden" name="pulseinspector_radar_mode" value="<?php echo esc_attr( $radar_enabled ? 'disable' : 'enable' ); ?>" />
						<?php wp_nonce_field( $this->nonce_action, $this->nonce_field ); ?>
						<button type="submit" class="button <?php echo esc_attr( $radar_enabled ? 'button-secondary' : 'button-primary' ); ?> button-small">
							<?php
							echo esc_html(
								$radar_enabled
									? __( 'Disable Load Radar', 'pulseinspector' )
									: __( 'Enable Load Radar', 'pulseinspector' )
							);
							?>
						</button>
					</form>

					<?php if ( $radar_enabled ) : ?>
						<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" class="pulseinspector-inline-form pulseinspector-sample-form">
							<input type="hidden" name="action" value="pulseinspector_save_radar_settings" />
							<?php wp_nonce_field( $this->nonce_action, $this->nonce_field ); ?>
							<label for="pulseinspector-sample-rate" class="pulseinspector-meta">
								<?php esc_html_e( 'Sampling 1 in:', 'pulseinspector' ); ?>
							</label>
							<input
								id="pulseinspector-sample-rate"
								name="pulseinspector_sample_rate"
								type="number"
								min="1"
								max="500"
								value="<?php echo esc_attr( (string) $sample_rate ); ?>"
								class="small-text"
							/>
							<button type="submit" class="button button-secondary button-small">
								<?php esc_html_e( 'Save', 'pulseinspector' ); ?>
							</button>
						</form>
					<?php endif; ?>
				</div>
			</div>

			<div class="pulseinspector-verdicts-grid">
				<?php foreach ( $verdicts as $verdict ) : ?>
					<div class="pulseinspector-verdict pulseinspector-verdict-<?php echo esc_attr( (string) $verdict['level'] ); ?>">
						<div class="pulseinspector-verdict-title"><?php echo esc_html( (string) $verdict['title'] ); ?></div>
						<p class="pulseinspector-verdict-desc"><?php echo esc_html( (string) $verdict['description'] ); ?></p>
						<?php if ( ! empty( $verdict['action_url'] ) && ! empty( $verdict['action_label'] ) ) : ?>
							<a href="<?php echo esc_url( (string) $verdict['action_url'] ); ?>" class="button button-secondary button-small">
								<?php echo esc_html( (string) $verdict['action_label'] ); ?>
							</a>
						<?php endif; ?>
					</div>
				<?php endforeach; ?>
			</div>
		</div>

		<div class="pulseinspector-card pulseinspector-section-gap">
			<div class="pulseinspector-card-head">
				<div>
					<h2>
						<?php
						$this->render_label_with_tip(
							__( 'Load & Protection Trends', 'pulseinspector' ),
							__( 'Lightweight local SVG charts built from hourly aggregated buckets (14-day retention). Zero external CDNs and zero per-hit database writes.', 'pulseinspector' )
						);
						?>
					</h2>
				</div>
				<div class="pulseinspector-range-switcher" role="group" aria-label="<?php esc_attr_e( 'Chart timeframe', 'pulseinspector' ); ?>">
					<button type="button" class="button button-primary button-small" data-pulseinspector-range="24h">
						<?php esc_html_e( '24 Hours', 'pulseinspector' ); ?>
					</button>
					<button type="button" class="button button-secondary button-small" data-pulseinspector-range="7d">
						<?php esc_html_e( '7 Days', 'pulseinspector' ); ?>
					</button>
				</div>
			</div>

			<div class="pulseinspector-kpi-strip">
				<div class="pulseinspector-kpi-box">
					<span class="pulseinspector-kpi-label"><?php esc_html_e( 'Total Hits', 'pulseinspector' ); ?></span>
					<strong id="pulseinspector-kpi-hits"><?php echo esc_html( (string) ( $summary['total_hits'] ?? 0 ) ); ?></strong>
				</div>
				<div class="pulseinspector-kpi-box">
					<span class="pulseinspector-kpi-label"><?php esc_html_e( 'Bot Hits', 'pulseinspector' ); ?></span>
					<strong id="pulseinspector-kpi-bots"><?php echo esc_html( (string) ( $summary['bot_hits'] ?? 0 ) ); ?></strong>
				</div>
				<div class="pulseinspector-kpi-box">
					<span class="pulseinspector-kpi-label"><?php esc_html_e( 'Blocked (PHP)', 'pulseinspector' ); ?></span>
					<strong id="pulseinspector-kpi-blocked"><?php echo esc_html( (string) ( $summary['blocked_hits'] ?? 0 ) ); ?></strong>
				</div>
				<div class="pulseinspector-kpi-box">
					<span class="pulseinspector-kpi-label"><?php esc_html_e( 'Avg PHP Time', 'pulseinspector' ); ?></span>
					<strong id="pulseinspector-kpi-php">
						<?php
						echo esc_html(
							! empty( $summary['sample_count'] )
								? (string) ( $summary['avg_php_ms'] ?? 0 ) . ' ' . __( 'ms', 'pulseinspector' )
								: '—'
						);
						?>
					</strong>
				</div>
				<div class="pulseinspector-kpi-box">
					<span class="pulseinspector-kpi-label"><?php esc_html_e( 'Peak RAM', 'pulseinspector' ); ?></span>
					<strong id="pulseinspector-kpi-ram">
						<?php
						echo esc_html(
							! empty( $summary['sample_count'] )
								? (string) ( $summary['peak_ram_mb'] ?? 0 ) . ' ' . __( 'MB', 'pulseinspector' )
								: '—'
						);
						?>
					</strong>
				</div>
				<div class="pulseinspector-kpi-box">
					<span class="pulseinspector-kpi-label"><?php esc_html_e( 'Avg SQL Queries', 'pulseinspector' ); ?></span>
					<strong id="pulseinspector-kpi-sql">
						<?php
						echo esc_html(
							! empty( $summary['sample_count'] )
								? (string) ( $summary['avg_sql_count'] ?? 0 )
								: '—'
						);
						?>
					</strong>
				</div>
			</div>

			<div class="pulseinspector-charts-grid">
				<div class="pulseinspector-chart-panel">
					<div class="pulseinspector-chart-head">
						<strong><?php esc_html_e( 'Traffic, Bots & Blocked Load', 'pulseinspector' ); ?></strong>
						<div class="pulseinspector-legend">
							<span class="pulseinspector-legend-item"><i class="pulseinspector-swatch pulseinspector-sw-blue"></i><?php esc_html_e( 'Hits', 'pulseinspector' ); ?></span>
							<span class="pulseinspector-legend-item"><i class="pulseinspector-swatch pulseinspector-sw-amber"></i><?php esc_html_e( 'Bots', 'pulseinspector' ); ?></span>
							<span class="pulseinspector-legend-item"><i class="pulseinspector-swatch pulseinspector-sw-green"></i><?php esc_html_e( 'Blocked', 'pulseinspector' ); ?></span>
						</div>
					</div>
					<div id="pulseinspector-chart-traffic" class="pulseinspector-chart-canvas"></div>
				</div>

				<div class="pulseinspector-chart-panel">
					<div class="pulseinspector-chart-head">
						<strong><?php esc_html_e( 'Average PHP Time & Peak RAM', 'pulseinspector' ); ?></strong>
						<div class="pulseinspector-legend">
							<span class="pulseinspector-legend-item"><i class="pulseinspector-swatch pulseinspector-sw-indigo"></i><?php esc_html_e( 'PHP (ms)', 'pulseinspector' ); ?></span>
							<span class="pulseinspector-legend-item"><i class="pulseinspector-swatch pulseinspector-sw-teal"></i><?php esc_html_e( 'RAM (MB)', 'pulseinspector' ); ?></span>
						</div>
					</div>
					<div id="pulseinspector-chart-perf" class="pulseinspector-chart-canvas"></div>
				</div>
			</div>
		</div>

		<div class="pulseinspector-grid pulseinspector-section-gap">
			<div class="pulseinspector-card">
				<div class="pulseinspector-card-head">
					<h2>
						<?php
						$this->render_label_with_tip(
							__( 'Bucket 1: Traffic, Bots & Shield Savings', 'pulseinspector' ),
							__( 'Tracks hits to search (?s=), WooCommerce filters, wp-login.php, xmlrpc.php, admin-ajax.php, and suspicious bots in hourly buckets without per-hit DB writes.', 'pulseinspector' )
						);
						?>
					</h2>
					<span class="pulseinspector-pill <?php echo esc_attr( $radar_enabled ? 'pulseinspector-pill-ok' : 'pulseinspector-pill-neutral' ); ?>">
						<?php echo esc_html( $radar_enabled ? __( 'Collecting', 'pulseinspector' ) : __( 'Paused', 'pulseinspector' ) ); ?>
					</span>
				</div>

				<table class="widefat striped pulseinspector-table">
					<tbody>
						<tr>
							<th><?php esc_html_e( '24h Search Queries', 'pulseinspector' ); ?> <span class="pulseinspector-nowrap">(?s=)</span></th>
							<td><strong><?php echo esc_html( (string) ( $summary['search_hits'] ?? 0 ) ); ?></strong></td>
						</tr>
						<tr>
							<th><?php esc_html_e( '24h WooCommerce Filter Hits', 'pulseinspector' ); ?></th>
							<td><strong><?php echo esc_html( (string) ( $summary['woo_filter_hits'] ?? 0 ) ); ?></strong></td>
						</tr>
						<tr>
							<th><?php esc_html_e( '24h wp-login.php / xmlrpc.php', 'pulseinspector' ); ?></th>
							<td>
								<strong><?php echo esc_html( (string) ( $summary['login_hits'] ?? 0 ) ); ?></strong>
								/
								<strong><?php echo esc_html( (string) ( $summary['xmlrpc_hits'] ?? 0 ) ); ?></strong>
							</td>
						</tr>
						<tr>
							<th><?php esc_html_e( '24h admin-ajax.php Hits', 'pulseinspector' ); ?></th>
							<td>
								<strong><?php echo esc_html( (string) ( $ajax['hits_24h'] ?? 0 ) ); ?></strong>
								<span class="pulseinspector-meta">
									(<?php echo esc_html( (string) ( $ajax['share_pct'] ?? 0 ) ); ?>%)
								</span>
							</td>
						</tr>
						<tr>
							<th><?php esc_html_e( 'Edge Shield Status', 'pulseinspector' ); ?></th>
							<td>
								<?php if ( Plugin::is_module_enabled( 'shield' ) ) : ?>
									<span class="pulseinspector-pill pulseinspector-pill-ok"><?php esc_html_e( 'Blocking bots before PHP', 'pulseinspector' ); ?></span>
								<?php else : ?>
									<span class="pulseinspector-pill pulseinspector-pill-warn"><?php esc_html_e( 'Shield is off', 'pulseinspector' ); ?></span>
									<a href="<?php echo esc_url( admin_url( 'admin.php?page=pulseinspector&tab=shield' ) ); ?>" class="button button-secondary button-small">
										<?php esc_html_e( 'Go to Shield', 'pulseinspector' ); ?>
									</a>
								<?php endif; ?>
							</td>
						</tr>
					</tbody>
				</table>
			</div>

			<div class="pulseinspector-card">
				<div class="pulseinspector-card-head">
					<h2>
						<?php
						$this->render_label_with_tip(
							__( 'Bucket 2: Scripts, Memory & Plugins', 'pulseinspector' ),
							__( 'Passively samples 1 in N visits for PHP time, peak RAM, and SQL count. Click Benchmark Plugins Now for an on-demand breakdown of active plugins and theme weight.', 'pulseinspector' )
						);
						?>
					</h2>
					<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" class="pulseinspector-inline-form">
						<input type="hidden" name="action" value="pulseinspector_run_benchmark" />
						<?php wp_nonce_field( $this->nonce_action, $this->nonce_field ); ?>
						<button id="pulseinspector-btn-benchmark" type="submit" class="button button-primary button-small">
							<?php esc_html_e( 'Benchmark Plugins Now', 'pulseinspector' ); ?>
						</button>
					</form>
				</div>

				<div id="pulseinspector-benchmark-results">
					<?php if ( null === $benchmark || empty( $benchmark['items'] ) ) : ?>
						<p class="pulseinspector-meta">
							<?php esc_html_e( 'No plugin benchmark recorded yet. Click "Benchmark Plugins Now" to inspect active plugins and theme overhead in % and ms.', 'pulseinspector' ); ?>
						</p>
					<?php else : ?>
						<div class="pulseinspector-meta">
							<?php
							printf(
								/* translators: 1: Baseline ms, 2: Peak RAM MB, 3: SQL queries count, 4: Local timestamp. */
								esc_html__( 'Baseline: %1$s ms | Peak RAM: %2$s MB | SQL: %3$d (%4$s)', 'pulseinspector' ),
								esc_html( (string) ( $benchmark['baseline_ms'] ?? 0 ) ),
								esc_html( (string) ( $benchmark['peak_ram_mb'] ?? 0 ) ),
								(int) ( $benchmark['sql_count'] ?? 0 ),
								esc_html( wp_date( 'Y-m-d H:i:s', (int) ( $benchmark['tested_at'] ?? time() ) ) )
							);
							?>
						</div>
						<div class="pulseinspector-bench-list">
							<?php foreach ( (array) $benchmark['items'] as $item ) : ?>
								<?php
								$pct = (float) ( $item['share_pct'] ?? 0 );
								?>
								<div class="pulseinspector-bench-row">
									<div class="pulseinspector-bench-top">
										<strong>
											<?php
											echo esc_html( (string) ( $item['name'] ?? '' ) );
											if ( 'theme' === ( $item['type'] ?? '' ) ) {
												echo ' (' . esc_html__( 'Theme', 'pulseinspector' ) . ')';
											}
											?>
										</strong>
										<span class="pulseinspector-meta">
											<?php
											printf(
												/* translators: 1: Share percentage, 2: Estimated ms, 3: Registered hooks count. */
												esc_html__( '%1$s%% (~%2$s ms | %3$d hooks)', 'pulseinspector' ),
												esc_html( (string) $pct ),
												esc_html( (string) ( $item['est_ms'] ?? 0 ) ),
												(int) ( $item['hooks_count'] ?? 0 )
											);
											?>
										</span>
									</div>
									<div class="pulseinspector-bar-track">
										<div
											class="pulseinspector-bar-fill <?php echo esc_attr( $pct >= 25.0 ? 'pulseinspector-bar-warn' : '' ); ?>"
											style="width: <?php echo esc_attr( (string) max( 2.0, min( 100.0, $pct ) ) ); ?>%;"
										></div>
									</div>
								</div>
							<?php endforeach; ?>
						</div>
					<?php endif; ?>
				</div>
			</div>
		</div>

		<div class="pulseinspector-grid">
			<div class="pulseinspector-card">
				<div class="pulseinspector-card-head">
					<h2>
						<?php
						$this->render_label_with_tip(
							__( 'Bucket 3: Background & Database', 'pulseinspector' ),
							__( 'Checks wp_options autoload weight (healthy norm: under 800 KB / 1 MB), overdue wp-cron events, WooCommerce Action Scheduler queue, and admin-ajax.php activity. Cached for 10 minutes.', 'pulseinspector' )
						);
						?>
					</h2>
					<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" class="pulseinspector-inline-form">
						<input type="hidden" name="action" value="pulseinspector_refresh_audit" />
						<?php wp_nonce_field( $this->nonce_action, $this->nonce_field ); ?>
						<button id="pulseinspector-btn-refresh-audit" type="submit" class="button button-secondary button-small">
							<?php esc_html_e( 'Refresh Audit', 'pulseinspector' ); ?>
						</button>
					</form>
				</div>

				<table class="widefat striped pulseinspector-table">
					<tbody>
						<tr>
							<th>
								<?php
								$this->render_label_with_tip(
									__( 'Autoload Weight (wp_options)', 'pulseinspector' ),
									__( 'Autoloaded options are loaded into RAM on EVERY WordPress request. Keeping total weight under 800 KB keeps TTFB fast on shared hosting.', 'pulseinspector' )
								);
								?>
							</th>
							<td>
								<?php
								$al_status = (string) ( $autoload['status'] ?? 'ok' );
								$al_kb     = (float) ( $autoload['total_kb'] ?? 0 );
								$al_pill   = 'ok' === $al_status ? 'pulseinspector-pill-ok' : ( 'warn' === $al_status ? 'pulseinspector-pill-warn' : 'pulseinspector-pill-err' );
								?>
								<span class="pulseinspector-pill <?php echo esc_attr( $al_pill ); ?>">
									<?php
									printf(
										/* translators: %s: Total autoload weight in KB. */
										esc_html__( '%s KB (norm < 800 KB)', 'pulseinspector' ),
										esc_html( number_format_i18n( $al_kb, 1 ) )
									);
									?>
								</span>
								<div class="pulseinspector-meta">
									<?php
									printf(
										/* translators: %d: Number of autoloaded wp_options rows. */
										esc_html__( '%d autoloaded options', 'pulseinspector' ),
										(int) ( $autoload['opt_count'] ?? 0 )
									);
									?>
								</div>
							</td>
						</tr>
						<tr>
							<th>
								<?php
								$this->render_label_with_tip(
									__( 'Overdue WP-Cron Tasks', 'pulseinspector' ),
									__( 'Scheduled WordPress jobs more than 5 minutes behind schedule. Overdue tasks signal cron congestion or disabled server cron.', 'pulseinspector' )
								);
								?>
							</th>
							<td>
								<?php
								$cr_status = (string) ( $wp_cron['status'] ?? 'ok' );
								$cr_pill   = 'ok' === $cr_status ? 'pulseinspector-pill-ok' : ( 'warn' === $cr_status ? 'pulseinspector-pill-warn' : 'pulseinspector-pill-err' );
								?>
								<span class="pulseinspector-pill <?php echo esc_attr( $cr_pill ); ?>">
									<?php
									printf(
										/* translators: 1: Overdue cron count, 2: Total scheduled events. */
										esc_html__( '%1$d overdue / %2$d total', 'pulseinspector' ),
										(int) ( $wp_cron['overdue_count'] ?? 0 ),
										(int) ( $wp_cron['total_events'] ?? 0 )
									);
									?>
								</span>
								<?php if ( ! empty( $wp_cron['overdue_hooks'] ) ) : ?>
									<div class="pulseinspector-meta">
										<code><?php echo esc_html( implode( ', ', (array) $wp_cron['overdue_hooks'] ) ); ?></code>
									</div>
								<?php endif; ?>
							</td>
						</tr>
						<tr>
							<th><?php esc_html_e( 'Action Scheduler Queue', 'pulseinspector' ); ?></th>
							<td>
								<?php if ( ! empty( $as_queue['available'] ) ) : ?>
									<?php
									$as_status = (string) ( $as_queue['status'] ?? 'ok' );
									$as_pill   = 'ok' === $as_status ? 'pulseinspector-pill-ok' : ( 'warn' === $as_status ? 'pulseinspector-pill-warn' : 'pulseinspector-pill-err' );
									?>
									<span class="pulseinspector-pill <?php echo esc_attr( $as_pill ); ?>">
										<?php
										printf(
											/* translators: 1: Pending count, 2: Overdue count, 3: Failed count. */
											esc_html__( 'Pending: %1$d | Overdue: %2$d | Failed: %3$d', 'pulseinspector' ),
											(int) ( $as_queue['pending'] ?? 0 ),
											(int) ( $as_queue['overdue'] ?? 0 ),
											(int) ( $as_queue['failed'] ?? 0 )
										);
										?>
									</span>
								<?php else : ?>
									<span class="pulseinspector-pill pulseinspector-pill-neutral"><?php esc_html_e( 'Not installed (WooCommerce inactive)', 'pulseinspector' ); ?></span>
								<?php endif; ?>
							</td>
						</tr>
					</tbody>
				</table>

				<?php if ( ! empty( $autoload['top_options'] ) ) : ?>
					<h3 class="pulseinspector-subhead"><?php esc_html_e( 'Top 10 Heaviest Autoload Options', 'pulseinspector' ); ?></h3>
					<table class="widefat striped pulseinspector-mini-table">
						<thead>
							<tr>
								<th><?php esc_html_e( 'Option Name', 'pulseinspector' ); ?></th>
								<th class="pulseinspector-num-col"><?php esc_html_e( 'Size', 'pulseinspector' ); ?></th>
							</tr>
						</thead>
						<tbody>
							<?php foreach ( (array) $autoload['top_options'] as $opt ) : ?>
								<tr>
									<td><code><?php echo esc_html( (string) ( $opt['name'] ?? '' ) ); ?></code></td>
									<td class="pulseinspector-num-col"><?php echo esc_html( number_format_i18n( (float) ( $opt['size_kb'] ?? 0 ), 1 ) . ' ' . __( 'KB', 'pulseinspector' ) ); ?></td>
								</tr>
							<?php endforeach; ?>
						</tbody>
					</table>
				<?php endif; ?>
			</div>

			<div class="pulseinspector-card">
				<?php
				$int_overall = is_array( $integrity_report ) ? (string) ( $integrity_report['overall_status'] ?? 'ok' ) : 'neutral';
				$int_alerts  = is_array( $integrity_report ) ? (int) ( $integrity_report['alert_count'] ?? 0 ) : 0;
				$int_pill    = 'ok' === $int_overall ? 'pulseinspector-pill-ok' : ( 'err' === $int_overall ? 'pulseinspector-pill-err' : ( 'warn' === $int_overall ? 'pulseinspector-pill-warn' : 'pulseinspector-pill-neutral' ) );
				?>
				<div class="pulseinspector-card-head">
					<h2>
						<?php
						$this->render_label_with_tip(
							__( 'Bucket 4: Integrity Watchdog', 'pulseinspector' ),
							__( 'Live security integrity status across WordPress core checksums, critical file SHA-256 baselines, uploads/ PHP scanning, administrator accounts, and PHP ini directives.', 'pulseinspector' )
						);
						?>
					</h2>
					<div>
						<span class="pulseinspector-pill <?php echo esc_attr( $int_pill ); ?>">
							<?php
							if ( null === $integrity_report ) {
								esc_html_e( 'Not Scanned Yet', 'pulseinspector' );
							} elseif ( 'err' === $int_overall ) {
								printf(
									/* translators: %d: Number of integrity alerts. */
									esc_html__( '%d Issue(s) Found', 'pulseinspector' ),
									(int) $int_alerts
								);
							} elseif ( 'warn' === $int_overall ) {
								esc_html_e( 'Review Needed', 'pulseinspector' );
							} else {
								esc_html_e( 'All Checks Clean', 'pulseinspector' );
							}
							?>
						</span>
					</div>
				</div>

				<?php if ( is_array( $integrity_report ) ) : ?>
					<?php
					$int_core     = isset( $integrity_report['core_checksums'] ) && is_array( $integrity_report['core_checksums'] ) ? $integrity_report['core_checksums'] : array();
					$int_critical = isset( $integrity_report['critical_files'] ) && is_array( $integrity_report['critical_files'] ) ? $integrity_report['critical_files'] : array();
					$int_uploads  = isset( $integrity_report['uploads_php'] ) && is_array( $integrity_report['uploads_php'] ) ? $integrity_report['uploads_php'] : array();
					$int_admins   = isset( $integrity_report['admins'] ) && is_array( $integrity_report['admins'] ) ? $integrity_report['admins'] : array();
					$int_php_dir  = isset( $integrity_report['php_directives'] ) && is_array( $integrity_report['php_directives'] ) ? $integrity_report['php_directives'] : array();
					$uploads_cnt  = (int) ( $int_uploads['found_total'] ?? 0 );
					$new_adm_cnt  = isset( $int_admins['new_admins'] ) && is_array( $int_admins['new_admins'] ) ? count( $int_admins['new_admins'] ) : 0;
					$crit_mod     = (int) ( $int_critical['modified_count'] ?? 0 ) + (int) ( $int_critical['missing_count'] ?? 0 );
					$crit_perm    = (int) ( $int_critical['perm_err_count'] ?? 0 ) + (int) ( $int_critical['perm_warn_count'] ?? 0 );
					$core_st      = (string) ( $int_core['status'] ?? 'unavailable' );
					$php_dir_bad  = ! empty( $int_php_dir['auto_prepend_set'] ) || ! empty( $int_php_dir['auto_append_set'] );
					?>
					<table class="widefat striped pulseinspector-table">
						<tbody>
							<tr>
								<th><?php esc_html_e( 'Critical Files & Perms', 'pulseinspector' ); ?></th>
								<td>
									<?php if ( $crit_mod > 0 ) : ?>
										<span class="pulseinspector-pill pulseinspector-pill-err">
											<?php
											printf(
												/* translators: %d: Number of modified or missing critical files. */
												esc_html__( '%d Changed / Missing', 'pulseinspector' ),
												(int) $crit_mod
											);
											?>
										</span>
									<?php elseif ( $crit_perm > 0 ) : ?>
										<span class="pulseinspector-pill pulseinspector-pill-warn"><?php esc_html_e( 'Review Permissions', 'pulseinspector' ); ?></span>
									<?php else : ?>
										<span class="pulseinspector-pill pulseinspector-pill-ok"><?php esc_html_e( 'Verified', 'pulseinspector' ); ?></span>
									<?php endif; ?>
								</td>
							</tr>
							<tr>
								<th><?php esc_html_e( 'PHP Files in Uploads', 'pulseinspector' ); ?></th>
								<td>
									<?php if ( $uploads_cnt > 0 ) : ?>
										<span class="pulseinspector-pill pulseinspector-pill-err">
											<?php
											printf(
												/* translators: %d: Number of PHP files found in uploads/. */
												esc_html__( '%d PHP File(s) Found', 'pulseinspector' ),
												(int) $uploads_cnt
											);
											?>
										</span>
									<?php else : ?>
										<span class="pulseinspector-pill pulseinspector-pill-ok"><?php esc_html_e( 'Clean (0 PHP Files)', 'pulseinspector' ); ?></span>
									<?php endif; ?>
								</td>
							</tr>
							<tr>
								<th><?php esc_html_e( 'Administrator Accounts', 'pulseinspector' ); ?></th>
								<td>
									<strong><?php echo esc_html( (string) ( $int_admins['current_count'] ?? 0 ) ); ?></strong>
									<?php if ( $new_adm_cnt > 0 ) : ?>
										<span class="pulseinspector-pill pulseinspector-pill-err">
											<?php
											printf(
												/* translators: %d: Number of unapproved administrator accounts. */
												esc_html__( '%d Unapproved Admin(s)', 'pulseinspector' ),
												(int) $new_adm_cnt
											);
											?>
										</span>
									<?php else : ?>
										<span class="pulseinspector-pill pulseinspector-pill-ok"><?php esc_html_e( 'Roster Approved', 'pulseinspector' ); ?></span>
									<?php endif; ?>
								</td>
							</tr>
							<tr>
								<th><?php esc_html_e( 'WordPress Core Checksums', 'pulseinspector' ); ?></th>
								<td>
									<?php if ( 'ok' === $core_st ) : ?>
										<span class="pulseinspector-pill pulseinspector-pill-ok"><?php esc_html_e( 'Core Verified', 'pulseinspector' ); ?></span>
									<?php elseif ( 'err' === $core_st ) : ?>
										<span class="pulseinspector-pill pulseinspector-pill-err"><?php esc_html_e( 'Mismatch Detected', 'pulseinspector' ); ?></span>
									<?php elseif ( 'warn' === $core_st ) : ?>
										<span class="pulseinspector-pill pulseinspector-pill-warn"><?php esc_html_e( 'Partial Verification', 'pulseinspector' ); ?></span>
									<?php else : ?>
										<span class="pulseinspector-pill pulseinspector-pill-info"><?php esc_html_e( 'API Unavailable / Unlisted Build', 'pulseinspector' ); ?></span>
									<?php endif; ?>
								</td>
							</tr>
							<tr>
								<th><?php esc_html_e( 'Dangerous PHP Directives', 'pulseinspector' ); ?></th>
								<td>
									<?php if ( $php_dir_bad ) : ?>
										<span class="pulseinspector-pill pulseinspector-pill-err"><?php esc_html_e( 'Directive Configured', 'pulseinspector' ); ?></span>
									<?php else : ?>
										<span class="pulseinspector-pill pulseinspector-pill-ok"><?php esc_html_e( 'Clean (None Set)', 'pulseinspector' ); ?></span>
									<?php endif; ?>
								</td>
							</tr>
						</tbody>
					</table>

					<div class="pulseinspector-actions">
						<a href="<?php echo esc_url( admin_url( 'admin.php?page=pulseinspector&tab=integrity' ) ); ?>" class="button button-secondary button-small">
							<?php esc_html_e( 'Go to Integrity Watchdog', 'pulseinspector' ); ?>
						</a>
						<?php if ( ! empty( $integrity_report['scanned_at'] ) ) : ?>
							<span class="pulseinspector-meta">
								<?php
								printf(
									/* translators: %s: Local formatted timestamp of the last integrity scan. */
									esc_html__( 'Last scan: %s', 'pulseinspector' ),
									esc_html( wp_date( 'Y-m-d H:i:s', (int) $integrity_report['scanned_at'] ) )
								);
								?>
							</span>
						<?php endif; ?>
					</div>
				<?php else : ?>
					<table class="widefat striped pulseinspector-table">
						<tbody>
							<tr>
								<th><?php esc_html_e( 'wp-config.php', 'pulseinspector' ); ?></th>
								<td>
									<?php
									$cfg_level = isset( $bridge['wp_config_perms_level'] ) ? (string) $bridge['wp_config_perms_level'] : 'ok';
									$cfg_perms = isset( $bridge['wp_config_perms'] ) ? (string) $bridge['wp_config_perms'] : '';
									?>
									<?php if ( ! empty( $bridge['wp_config_present'] ) && 'err' === $cfg_level ) : ?>
										<span class="pulseinspector-pill pulseinspector-pill-err"><?php esc_html_e( 'Insecure Permissions', 'pulseinspector' ); ?></span>
										<code><?php echo esc_html( $cfg_perms ); ?></code>
									<?php elseif ( ! empty( $bridge['wp_config_present'] ) && 'warn' === $cfg_level ) : ?>
										<span class="pulseinspector-pill pulseinspector-pill-warn"><?php esc_html_e( 'Writable by Group', 'pulseinspector' ); ?></span>
										<code><?php echo esc_html( $cfg_perms ); ?></code>
									<?php elseif ( ! empty( $bridge['wp_config_present'] ) ) : ?>
										<span class="pulseinspector-pill pulseinspector-pill-ok"><?php esc_html_e( 'Present', 'pulseinspector' ); ?></span>
										<?php if ( '' !== $cfg_perms ) : ?>
											<code><?php echo esc_html( $cfg_perms ); ?></code>
										<?php endif; ?>
									<?php else : ?>
										<span class="pulseinspector-pill pulseinspector-pill-warn"><?php esc_html_e( 'Not found in ABSPATH', 'pulseinspector' ); ?></span>
									<?php endif; ?>
								</td>
							</tr>
							<tr>
								<th><?php esc_html_e( 'Administrator Accounts', 'pulseinspector' ); ?></th>
								<td><strong><?php echo esc_html( (string) ( $bridge['admin_count'] ?? 0 ) ); ?></strong></td>
							</tr>
							<tr>
								<th><?php esc_html_e( 'Watchdog Module', 'pulseinspector' ); ?></th>
								<td>
									<span class="pulseinspector-pill <?php echo esc_attr( $integrity_enabled ? 'pulseinspector-pill-ok' : 'pulseinspector-pill-neutral' ); ?>">
										<?php echo esc_html( $integrity_enabled ? __( 'Active (Daily Cron)', 'pulseinspector' ) : __( 'Paused (Manual Only)', 'pulseinspector' ) ); ?>
									</span>
								</td>
							</tr>
						</tbody>
					</table>

					<div class="pulseinspector-actions">
						<a href="<?php echo esc_url( admin_url( 'admin.php?page=pulseinspector&tab=integrity' ) ); ?>" class="button button-primary button-small">
							<?php esc_html_e( 'Open Integrity Watchdog', 'pulseinspector' ); ?>
						</a>
					</div>
				<?php endif; ?>
			</div>
		</div>
		<?php
	}

	/**
	 * Builds concise beginner-friendly health verdicts with actionable buttons.
	 *
	 * @param array<string, mixed>      $env              Environment report.
	 * @param array<string, mixed>      $rollback         SafeRollback state.
	 * @param array<string, mixed>      $settings         Plugin settings.
	 * @param array<string, mixed>      $audit            Bucket 3/4 audit data.
	 * @param bool                      $radar_enabled    Whether Load Radar is enabled.
	 * @param array<string, mixed>|null $integrity_report Cached Integrity Watchdog report.
	 * @return array<int, array<string, string>>
	 */
	private function build_verdicts(
		array $env,
		array $rollback,
		array $settings,
		array $audit,
		bool $radar_enabled,
		?array $integrity_report = null
	): array {
		unset( $settings );

		$verdicts      = array();
		$integrity_url = admin_url( 'admin.php?page=pulseinspector&tab=integrity' );

		if ( is_array( $integrity_report ) ) {
			$uploads_found = (int) ( $integrity_report['uploads_php']['found_total'] ?? 0 );
			if ( $uploads_found > 0 ) {
				$verdicts[] = array(
					'level'        => 'err',
					'title'        => __( 'Executable PHP Found in Uploads', 'pulseinspector' ),
					'description'  => sprintf(
						/* translators: %d: Number of executable PHP files discovered in wp-content/uploads/. */
						__( 'Integrity Watchdog detected %d PHP file(s) inside wp-content/uploads/. Inspect and remove unauthorized scripts immediately.', 'pulseinspector' ),
						$uploads_found
					),
					'action_label' => __( 'Go to Integrity Watchdog', 'pulseinspector' ),
					'action_url'   => $integrity_url,
				);
			}

			$new_admins = isset( $integrity_report['admins']['new_admins'] ) && is_array( $integrity_report['admins']['new_admins'] )
				? count( $integrity_report['admins']['new_admins'] )
				: 0;
			if ( $new_admins > 0 ) {
				$verdicts[] = array(
					'level'        => 'err',
					'title'        => __( 'Unapproved Administrator Account', 'pulseinspector' ),
					'description'  => sprintf(
						/* translators: %d: Number of unapproved administrator accounts. */
						__( '%d new administrator account(s) are not in your approved list. Verify under Users or approve the updated roster.', 'pulseinspector' ),
						$new_admins
					),
					'action_label' => __( 'Go to Integrity Watchdog', 'pulseinspector' ),
					'action_url'   => $integrity_url,
				);
			}

			$crit_mod = (int) ( $integrity_report['critical_files']['modified_count'] ?? 0 ) + (int) ( $integrity_report['critical_files']['missing_count'] ?? 0 );
			if ( $crit_mod > 0 ) {
				$verdicts[] = array(
					'level'        => 'err',
					'title'        => __( 'Critical File Baseline Changed', 'pulseinspector' ),
					'description'  => sprintf(
						/* translators: %d: Number of modified or missing critical files. */
						__( '%d monitored critical file(s) (.htaccess, wp-config.php, or index.php) differ from their SHA-256 baseline.', 'pulseinspector' ),
						$crit_mod
					),
					'action_label' => __( 'Go to Integrity Watchdog', 'pulseinspector' ),
					'action_url'   => $integrity_url,
				);
			}

			if ( ! empty( $integrity_report['php_directives']['auto_prepend_set'] ) || ! empty( $integrity_report['php_directives']['auto_append_set'] ) ) {
				$verdicts[] = array(
					'level'        => 'err',
					'title'        => __( 'Dangerous PHP Directive Active', 'pulseinspector' ),
					'description'  => __( 'auto_prepend_file or auto_append_file is configured in PHP. Verify it belongs to your host and is not a persistent backdoor.', 'pulseinspector' ),
					'action_label' => __( 'Go to Integrity Watchdog', 'pulseinspector' ),
					'action_url'   => $integrity_url,
				);
			}

			if ( 'err' === (string) ( $integrity_report['core_checksums']['status'] ?? '' ) ) {
				$verdicts[] = array(
					'level'        => 'err',
					'title'        => __( 'WordPress Core File Mismatch', 'pulseinspector' ),
					'description'  => __( 'One or more WordPress core files do not match official WordPress.org checksums. Review the Integrity Watchdog report.', 'pulseinspector' ),
					'action_label' => __( 'Go to Integrity Watchdog', 'pulseinspector' ),
					'action_url'   => $integrity_url,
				);
			}
		}

		$cfg_level = (string) ( $audit['integrity_bridge']['wp_config_perms_level'] ?? 'ok' );
		$cfg_perms = (string) ( $audit['integrity_bridge']['wp_config_perms'] ?? '' );
		if ( 'err' === $cfg_level || 'warn' === $cfg_level ) {
			$verdicts[] = array(
				'level'        => $cfg_level,
				'title'        => __( 'Insecure wp-config.php Permissions', 'pulseinspector' ),
				'description'  => sprintf(
					/* translators: %s: Octal permissions of wp-config.php (e.g. 0666). */
					__( 'wp-config.php currently has permissive rights (%s). Change permissions to 0640 or 0600 in your hosting file manager or via chmod.', 'pulseinspector' ),
					$cfg_perms
				),
				'action_label' => __( 'Go to Integrity Watchdog', 'pulseinspector' ),
				'action_url'   => $integrity_url,
			);
		}

		if ( 'pending_confirmation' === (string) ( $rollback['status'] ?? '' ) ) {
			$verdicts[] = array(
				'level'        => 'warn',
				'title'        => __( 'Confirm Recent .htaccess Changes', 'pulseinspector' ),
				'description'  => __( 'SafeRollback is waiting for your confirmation within the 10-minute safety window.', 'pulseinspector' ),
				'action_label' => __( 'Go to Shield', 'pulseinspector' ),
				'action_url'   => admin_url( 'admin.php?page=pulseinspector&tab=shield' ),
			);
		}

		if ( ! Plugin::is_module_enabled( 'shield' ) ) {
			$verdicts[] = array(
				'level'        => 'warn',
				'title'        => __( 'Edge Shield Is Disabled', 'pulseinspector' ),
				'description'  => __( 'AI crawlers and xmlrpc.php bots can still reach PHP. Enable the Recommended preset in 1 click to cut CPU load.', 'pulseinspector' ),
				'action_label' => __( 'Go to Shield', 'pulseinspector' ),
				'action_url'   => admin_url( 'admin.php?page=pulseinspector&tab=shield' ),
			);
		} else {
			$verdicts[] = array(
				'level'        => 'ok',
				'title'        => __( 'Edge Shield Active', 'pulseinspector' ),
				'description'  => __( 'Aggressive AI/SEO bots and risky endpoints are filtered before PHP boots.', 'pulseinspector' ),
				'action_label' => '',
				'action_url'   => '',
			);
		}

		$al_status = (string) ( $audit['autoload']['status'] ?? 'ok' );
		$al_kb     = (float) ( $audit['autoload']['total_kb'] ?? 0 );
		if ( 'err' === $al_status || 'warn' === $al_status ) {
			$verdicts[] = array(
				'level'        => $al_status,
				'title'        => __( 'Heavy Autoload in wp_options', 'pulseinspector' ),
				'description'  => sprintf(
					/* translators: %s: Total autoload weight in KB. */
					__( 'Your autoloaded wp_options weigh %s KB (recommended under 800 KB). Review the Top 10 heaviest options below.', 'pulseinspector' ),
					number_format_i18n( $al_kb, 1 )
				),
				'action_label' => '',
				'action_url'   => '',
			);
		} else {
			$verdicts[] = array(
				'level'        => 'ok',
				'title'        => __( 'Database Autoload Is Healthy', 'pulseinspector' ),
				'description'  => sprintf(
					/* translators: %s: Total autoload weight in KB. */
					__( 'Total autoloaded wp_options weight is %s KB — well within the 800 KB shared-hosting norm.', 'pulseinspector' ),
					number_format_i18n( $al_kb, 1 )
				),
				'action_label' => '',
				'action_url'   => '',
			);
		}

		$overdue = (int) ( $audit['wp_cron']['overdue_count'] ?? 0 );
		if ( $overdue > 0 ) {
			$verdicts[] = array(
				'level'        => $overdue > 5 ? 'err' : 'warn',
				'title'        => __( 'Overdue WP-Cron Jobs Detected', 'pulseinspector' ),
				'description'  => sprintf(
					/* translators: %d: Number of overdue WP-Cron events. */
					__( '%d scheduled WordPress task(s) are overdue. Check your server cron configuration in Diagnostics.', 'pulseinspector' ),
					$overdue
				),
				'action_label' => __( 'Open Diagnostics', 'pulseinspector' ),
				'action_url'   => admin_url( 'admin.php?page=pulseinspector&tab=diagnostics' ),
			);
		}

		$op_status = (string) ( $env['speed_audit']['opcache']['status'] ?? 'ok' );
		if ( 'warn' === $op_status ) {
			$verdicts[] = array(
				'level'        => 'warn',
				'title'        => __( 'PHP OPcache Needs Attention', 'pulseinspector' ),
				'description'  => (string) ( $env['speed_audit']['opcache']['recommendation'] ?? '' ),
				'action_label' => __( 'Open Speed Audit', 'pulseinspector' ),
				'action_url'   => admin_url( 'admin.php?page=pulseinspector&tab=diagnostics' ),
			);
		}

		if ( ! $radar_enabled ) {
			$verdicts[] = array(
				'level'        => 'info',
				'title'        => __( 'Load Radar Is Paused', 'pulseinspector' ),
				'description'  => __( 'Enable Load Radar above to start collecting hourly traffic, bot, PHP time, and RAM graphs with zero per-hit DB writes.', 'pulseinspector' ),
				'action_label' => '',
				'action_url'   => '',
			);
		}

		return array_slice( $verdicts, 0, 4 );
	}

	/**
	 * Renders a label with a pure-CSS ? tooltip glued to the last word so ? never breaks onto an orphan line.
	 *
	 * @param string $label   Heading text.
	 * @param string $tooltip Explanation text.
	 * @return void
	 */
	private function render_label_with_tip( string $label, string $tooltip ): void {
		$last_space = strrpos( $label, ' ' );
		if ( false !== $last_space ) {
			echo esc_html( substr( $label, 0, $last_space + 1 ) );
			$tail = substr( $label, $last_space + 1 );
		} else {
			$tail = $label;
		}
		?><span class="pulseinspector-nowrap"><?php echo esc_html( $tail ); ?><span class="pulseinspector-tip" tabindex="0" aria-label="<?php echo esc_attr( $tooltip ); ?>"><span class="pulseinspector-tip-icon" aria-hidden="true">?</span><span class="pulseinspector-tip-bubble" role="tooltip"><?php echo esc_html( $tooltip ); ?></span></span></span><?php
	}
}
