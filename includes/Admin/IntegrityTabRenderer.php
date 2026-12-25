<?php
/**
 * Integrity Watchdog ("Сторож целостности") admin tab renderer for PulseInspector Sprint 4.
 * Displays all 5 integrity blocks: Core Checksums, Critical Files, Uploads PHP, Admins, PHP Directives.
 *
 * @package PulseInspector\Admin
 */

namespace PulseInspector\Admin;

use PulseInspector\Core\Plugin;
use PulseInspector\Modules\Integrity\IntegrityModule;

defined( 'ABSPATH' ) || exit;

/**
 * Class IntegrityTabRenderer
 */
final class IntegrityTabRenderer {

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
	 * @param string $nonce_action Nonce action name.
	 * @param string $nonce_field  Nonce field name.
	 */
	public function __construct( string $nonce_action, string $nonce_field ) {
		$this->nonce_action = $nonce_action;
		$this->nonce_field  = $nonce_field;
	}

	/**
	 * Renders the complete Integrity Watchdog tab.
	 *
	 * @return void
	 */
	public function render(): void {
		$enabled   = Plugin::is_module_enabled( 'integrity' );
		$report    = IntegrityModule::get_cached_report();
		$next_cron = wp_next_scheduled( IntegrityModule::CRON_HOOK );

		$overall = is_array( $report ) ? (string) ( $report['overall_status'] ?? 'ok' ) : 'neutral';
		$alerts  = is_array( $report ) ? (int) ( $report['alert_count'] ?? 0 ) : 0;
		$warns   = is_array( $report ) ? (int) ( $report['warning_count'] ?? 0 ) : 0;
		?>
		<div class="pulseinspector-card">
			<div class="pulseinspector-card-head">
				<div>
					<h2>
						<?php
						$this->render_label_with_tip(
							__( 'Integrity Watchdog', 'pulseinspector' ),
							__( 'Monitors WordPress core checksums, critical config files (.htaccess, wp-config.php, index.php), unexpected PHP files in uploads/, administrator accounts, and dangerous PHP directives.', 'pulseinspector' )
						);
						?>
					</h2>
					<div class="pulseinspector-meta">
						<?php
						if ( is_array( $report ) && ! empty( $report['scanned_at'] ) ) {
							printf(
								/* translators: %s: Local formatted timestamp of the last integrity scan. */
								esc_html__( 'Last scan: %s', 'pulseinspector' ),
								esc_html( wp_date( 'Y-m-d H:i:s', (int) $report['scanned_at'] ) )
							);
						} else {
							esc_html_e( 'No integrity scan has been recorded yet.', 'pulseinspector' );
						}

						if ( $enabled && is_int( $next_cron ) && $next_cron > 0 ) {
							echo ' | ';
							printf(
								/* translators: %s: Local formatted timestamp of the next daily scheduled scan. */
								esc_html__( 'Next daily scan: %s', 'pulseinspector' ),
								esc_html( wp_date( 'Y-m-d H:i:s', $next_cron ) )
							);
						}
						?>
					</div>
				</div>

				<div class="pulseinspector-radar-controls">
					<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" class="pulseinspector-inline-form">
						<input type="hidden" name="action" value="pulseinspector_run_integrity_scan" />
						<?php wp_nonce_field( $this->nonce_action, $this->nonce_field ); ?>
						<button type="submit" class="button button-primary button-small">
							<?php esc_html_e( 'Run Integrity Scan Now', 'pulseinspector' ); ?>
						</button>
					</form>

					<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" class="pulseinspector-inline-form">
						<input type="hidden" name="action" value="pulseinspector_toggle_integrity" />
						<input type="hidden" name="pulseinspector_integrity_mode" value="<?php echo esc_attr( $enabled ? 'disable' : 'enable' ); ?>" />
						<?php wp_nonce_field( $this->nonce_action, $this->nonce_field ); ?>
						<button type="submit" class="button button-secondary button-small">
							<?php
							echo esc_html(
								$enabled
									? __( 'Disable Daily Watchdog', 'pulseinspector' )
									: __( 'Enable Daily Watchdog', 'pulseinspector' )
							);
							?>
						</button>
					</form>
				</div>
			</div>

			<div class="pulseinspector-kpi-strip">
				<div class="pulseinspector-kpi-box">
					<span class="pulseinspector-kpi-label"><?php esc_html_e( 'Watchdog Module', 'pulseinspector' ); ?></span>
					<div>
						<?php
						$this->render_pill(
							$enabled ? 'ok' : 'neutral',
							$enabled ? __( 'Active (Daily Cron)', 'pulseinspector' ) : __( 'Paused (Manual Only)', 'pulseinspector' )
						);
						?>
					</div>
				</div>
				<div class="pulseinspector-kpi-box">
					<span class="pulseinspector-kpi-label"><?php esc_html_e( 'Overall Integrity', 'pulseinspector' ); ?></span>
					<div>
						<?php
						if ( null === $report ) {
							$this->render_pill( 'neutral', __( 'Not Scanned Yet', 'pulseinspector' ) );
						} elseif ( 'err' === $overall ) {
							$this->render_pill(
								'err',
								sprintf(
									/* translators: %d: Number of critical integrity issues. */
									__( '%d Issue(s) Found', 'pulseinspector' ),
									$alerts
								)
							);
						} elseif ( 'warn' === $overall ) {
							$this->render_pill(
								'warn',
								sprintf(
									/* translators: %d: Number of warnings. */
									__( '%d Warning(s)', 'pulseinspector' ),
									$warns
								)
							);
						} else {
							$this->render_pill( 'ok', __( 'All Checks Clean', 'pulseinspector' ) );
						}
						?>
					</div>
				</div>
				<div class="pulseinspector-kpi-box">
					<span class="pulseinspector-kpi-label"><?php esc_html_e( 'PHP Files in Uploads', 'pulseinspector' ); ?></span>
					<strong>
						<?php
						echo esc_html(
							is_array( $report )
								? (string) ( $report['uploads_php']['found_total'] ?? 0 )
								: '—'
						);
						?>
					</strong>
				</div>
				<div class="pulseinspector-kpi-box">
					<span class="pulseinspector-kpi-label"><?php esc_html_e( 'Unapproved Admins', 'pulseinspector' ); ?></span>
					<strong>
						<?php
						$new_admins_count = is_array( $report ) && isset( $report['admins']['new_admins'] ) && is_array( $report['admins']['new_admins'] )
							? count( $report['admins']['new_admins'] )
							: 0;
						echo esc_html( is_array( $report ) ? (string) $new_admins_count : '—' );
						?>
					</strong>
				</div>
			</div>
		</div>

		<?php if ( null === $report ) : ?>
			<div class="pulseinspector-card pulseinspector-section-gap">
				<p class="pulseinspector-meta">
					<?php esc_html_e( 'Click "Run Integrity Scan Now" above to record SHA-256 baselines for .htaccess, wp-config.php, and index.php, verify WordPress core files, scan wp-content/uploads/ for hidden PHP scripts, and snapshot your administrator roster.', 'pulseinspector' ); ?>
				</p>
			</div>
			<?php
			return;
		endif;

		$core     = isset( $report['core_checksums'] ) && is_array( $report['core_checksums'] ) ? $report['core_checksums'] : array();
		$critical = isset( $report['critical_files'] ) && is_array( $report['critical_files'] ) ? $report['critical_files'] : array();
		$uploads  = isset( $report['uploads_php'] ) && is_array( $report['uploads_php'] ) ? $report['uploads_php'] : array();
		$admins   = isset( $report['admins'] ) && is_array( $report['admins'] ) ? $report['admins'] : array();
		$php_dir  = isset( $report['php_directives'] ) && is_array( $report['php_directives'] ) ? $report['php_directives'] : array();
		?>

		<div class="pulseinspector-grid pulseinspector-section-gap">
			<?php $this->render_critical_files_card( $critical ); ?>
			<?php $this->render_uploads_php_card( $uploads ); ?>
		</div>

		<div class="pulseinspector-grid">
			<?php $this->render_admins_card( $admins ); ?>
			<?php $this->render_core_checksums_card( $core ); ?>
		</div>

		<div class="pulseinspector-card">
			<?php $this->render_php_directives_card( $php_dir ); ?>
		</div>
		<?php
	}

	/**
	 * Renders Block 2: Critical Files SHA-256 Baselines & Permissions.
	 *
	 * @param array<string, mixed> $critical Critical files scan data.
	 * @return void
	 */
	private function render_critical_files_card( array $critical ): void {
		$files          = isset( $critical['files'] ) && is_array( $critical['files'] ) ? $critical['files'] : array();
		$modified_count = (int) ( $critical['modified_count'] ?? 0 );
		$status         = (string) ( $critical['status'] ?? 'ok' );
		?>
		<div class="pulseinspector-card">
			<div class="pulseinspector-card-head">
				<h2>
					<?php
					$this->render_label_with_tip(
						__( 'Critical Files & Permissions', 'pulseinspector' ),
						__( 'Tracks SHA-256 checksums of .htaccess, wp-config.php, and root index.php in {prefix}pulseinspector_file_hashes, plus checks POSIX write permissions. Legitimate SafeRollback updates sync .htaccess automatically.', 'pulseinspector' )
					);
					?>
				</h2>
				<div>
					<?php
					if ( 'err' === $status ) {
						$this->render_pill( 'err', __( 'Attention Required', 'pulseinspector' ) );
					} elseif ( 'warn' === $status ) {
						$this->render_pill( 'warn', __( 'Review Permissions', 'pulseinspector' ) );
					} else {
						$this->render_pill( 'ok', __( 'Verified', 'pulseinspector' ) );
					}
					?>
				</div>
			</div>

			<table class="widefat striped pulseinspector-mini-table">
				<thead>
					<tr>
						<th><?php esc_html_e( 'File', 'pulseinspector' ); ?></th>
						<th><?php esc_html_e( 'Hash Status', 'pulseinspector' ); ?></th>
						<th><?php esc_html_e( 'Permissions', 'pulseinspector' ); ?></th>
						<th><?php esc_html_e( 'Action', 'pulseinspector' ); ?></th>
					</tr>
				</thead>
				<tbody>
					<?php foreach ( $files as $file ) : ?>
						<?php
						if ( ! is_array( $file ) ) {
							continue;
						}
						$key         = (string) ( $file['key'] ?? '' );
						$f_status    = (string) ( $file['status'] ?? 'ok' );
						$perm_octal  = (string) ( $file['perms_octal'] ?? '' );
						$perm_status = (string) ( $file['perm_status'] ?? 'ok' );
						$rec_perms   = (string) ( $file['recommended_perms'] ?? '0644' );
						$cur_hash    = (string) ( $file['current_hash'] ?? '' );
						?>
						<tr>
							<td class="pulseinspector-file-col">
								<strong class="pulseinspector-nowrap"><code><?php echo esc_html( $key ); ?></code></strong>
								<?php if ( '' !== $cur_hash ) : ?>
									<div class="pulseinspector-meta">
										<code class="pulseinspector-hash-short" title="<?php echo esc_attr( $cur_hash ); ?>"><?php echo esc_html( substr( $cur_hash, 0, 12 ) . '…' ); ?></code>
									</div>
								<?php endif; ?>
							</td>
							<td>
								<?php
								if ( 'ok' === $f_status ) {
									$this->render_pill( 'ok', __( 'Matches Baseline', 'pulseinspector' ) );
								} elseif ( 'modified' === $f_status ) {
									$this->render_pill( 'err', __( 'Modified', 'pulseinspector' ) );
								} else {
									$this->render_pill( 'err', __( 'Missing', 'pulseinspector' ) );
								}
								?>
							</td>
							<td>
								<?php if ( '' !== $perm_octal ) : ?>
									<?php
									if ( 'err' === $perm_status ) {
										$this->render_pill( 'err', $perm_octal );
										?>
										<div class="pulseinspector-rec">
											<?php
											printf(
												/* translators: %s: Recommended octal permissions (e.g. 0640 / 0600 or 0644). */
												esc_html__( 'World-writable! Set to %s.', 'pulseinspector' ),
												esc_html( $rec_perms )
											);
											?>
										</div>
										<?php
									} elseif ( 'warn' === $perm_status ) {
										$this->render_pill( 'warn', $perm_octal );
										?>
										<div class="pulseinspector-rec">
											<?php
											printf(
												/* translators: %s: Recommended octal permissions (e.g. 0640 / 0600 or 0644). */
												esc_html__( 'Group-writable. Recommended: %s.', 'pulseinspector' ),
												esc_html( $rec_perms )
											);
											?>
										</div>
										<?php
									} else {
										$this->render_pill( 'ok', $perm_octal );
									}
									?>
								<?php else : ?>
									<span class="pulseinspector-meta">—</span>
								<?php endif; ?>
							</td>
							<td>
								<?php if ( 'modified' === $f_status && ! empty( $file['exists'] ) ) : ?>
									<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" class="pulseinspector-inline-form">
										<input type="hidden" name="action" value="pulseinspector_accept_file_baseline" />
										<input type="hidden" name="pulseinspector_file_key" value="<?php echo esc_attr( $key ); ?>" />
										<?php wp_nonce_field( $this->nonce_action, $this->nonce_field ); ?>
										<button type="submit" class="button button-secondary button-small">
											<?php esc_html_e( 'Accept as New Baseline', 'pulseinspector' ); ?>
										</button>
									</form>
								<?php else : ?>
									<span class="pulseinspector-meta">—</span>
								<?php endif; ?>
							</td>
						</tr>
					<?php endforeach; ?>
				</tbody>
			</table>

			<?php if ( $modified_count > 1 ) : ?>
				<div class="pulseinspector-actions">
					<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" class="pulseinspector-inline-form">
						<input type="hidden" name="action" value="pulseinspector_accept_file_baseline" />
						<input type="hidden" name="pulseinspector_file_key" value="" />
						<?php wp_nonce_field( $this->nonce_action, $this->nonce_field ); ?>
						<button type="submit" class="button button-secondary button-small">
							<?php esc_html_e( 'Accept All as New Baseline', 'pulseinspector' ); ?>
						</button>
					</form>
				</div>
			<?php endif; ?>
		</div>
		<?php
	}

	/**
	 * Renders Block 3: PHP Files inside wp-content/uploads/.
	 *
	 * @param array<string, mixed> $uploads Uploads scanner result.
	 * @return void
	 */
	private function render_uploads_php_card( array $uploads ): void {
		$found_files = isset( $uploads['found_files'] ) && is_array( $uploads['found_files'] ) ? $uploads['found_files'] : array();
		$found_total = (int) ( $uploads['found_total'] ?? 0 );
		$scanned     = (int) ( $uploads['scanned_files'] ?? 0 );
		$elapsed_ms  = (int) ( $uploads['elapsed_ms'] ?? 0 );
		$truncated   = ! empty( $uploads['truncated'] );
		?>
		<div class="pulseinspector-card">
			<div class="pulseinspector-card-head">
				<h2>
					<?php
					$this->render_label_with_tip(
						__( 'PHP Files in Uploads Directory', 'pulseinspector' ),
						__( 'Recursively checks wp-content/uploads/ for executable PHP scripts (.php, .phtml, .phar, .php5/7/8) without following symlinks. Uploads should normally hold only media files.', 'pulseinspector' )
					);
					?>
				</h2>
				<div>
					<?php
					if ( $found_total > 0 ) {
						$this->render_pill(
							'err',
							sprintf(
								/* translators: %d: Number of PHP files detected inside uploads. */
								__( '%d PHP File(s) Found', 'pulseinspector' ),
								$found_total
							)
						);
					} elseif ( $truncated ) {
						$this->render_pill( 'warn', __( 'Partial Scan', 'pulseinspector' ) );
					} else {
						$this->render_pill( 'ok', __( 'Clean (0 PHP Files)', 'pulseinspector' ) );
					}
					?>
				</div>
			</div>

			<div class="pulseinspector-meta">
				<?php
				printf(
					/* translators: 1: Scanned entries count, 2: Scan duration in ms. */
					esc_html__( 'Inspected %1$s filesystem entries in %2$d ms.', 'pulseinspector' ),
					esc_html( number_format_i18n( $scanned ) ),
					(int) $elapsed_ms
				);
				?>
			</div>

			<?php if ( $truncated ) : ?>
				<div class="pulseinspector-inline-alert pulseinspector-inline-alert-warn pulseinspector-section-gap-sm">
					<?php esc_html_e( 'Scan stopped early to protect shared-hosting CPU limits (15,000 entries or 5s cap reached).', 'pulseinspector' ); ?>
				</div>
			<?php endif; ?>

			<?php if ( $found_total > 0 ) : ?>
				<div class="pulseinspector-inline-alert pulseinspector-inline-alert-err pulseinspector-section-gap-sm">
					<?php esc_html_e( 'Executable PHP scripts inside wp-content/uploads/ are a common indicator of backdoors or malicious uploads. Inspect each file carefully and delete unauthorized scripts via your hosting file manager or SSH.', 'pulseinspector' ); ?>
				</div>

				<table class="widefat striped pulseinspector-mini-table">
					<thead>
						<tr>
							<th><?php esc_html_e( 'Relative Path', 'pulseinspector' ); ?></th>
							<th class="pulseinspector-num-col"><?php esc_html_e( 'Size', 'pulseinspector' ); ?></th>
							<th><?php esc_html_e( 'Modified', 'pulseinspector' ); ?></th>
						</tr>
					</thead>
					<tbody>
						<?php foreach ( $found_files as $item ) : ?>
							<?php
							if ( ! is_array( $item ) ) {
								continue;
							}
							$size_kb = round( ( (int) ( $item['size_bytes'] ?? 0 ) ) / 1024, 1 );
							$mtime   = (int) ( $item['mtime'] ?? 0 );
							?>
							<tr>
								<td><code><?php echo esc_html( (string) ( $item['path'] ?? '' ) ); ?></code></td>
								<td class="pulseinspector-num-col"><?php echo esc_html( number_format_i18n( $size_kb, 1 ) . ' ' . __( 'KB', 'pulseinspector' ) ); ?></td>
								<td><code><?php echo esc_html( $mtime > 0 ? wp_date( 'Y-m-d H:i:s', $mtime ) : '—' ); ?></code></td>
							</tr>
						<?php endforeach; ?>
					</tbody>
				</table>
			<?php else : ?>
				<p class="pulseinspector-rec">
					<?php esc_html_e( 'No executable PHP scripts were found in wp-content/uploads/.', 'pulseinspector' ); ?>
				</p>
			<?php endif; ?>
		</div>
		<?php
	}

	/**
	 * Renders Block 4: Administrator Accounts Roster.
	 *
	 * @param array<string, mixed> $admins Admin watcher result.
	 * @return void
	 */
	private function render_admins_card( array $admins ): void {
		$current_admins = isset( $admins['current_admins'] ) && is_array( $admins['current_admins'] ) ? $admins['current_admins'] : array();
		$new_admins     = isset( $admins['new_admins'] ) && is_array( $admins['new_admins'] ) ? $admins['new_admins'] : array();
		$removed_admins = isset( $admins['removed_admins'] ) && is_array( $admins['removed_admins'] ) ? $admins['removed_admins'] : array();

		$new_ids = array();
		foreach ( $new_admins as $na ) {
			if ( is_array( $na ) && isset( $na['id'] ) ) {
				$new_ids[ (int) $na['id'] ] = true;
			}
		}
		?>
		<div class="pulseinspector-card">
			<div class="pulseinspector-card-head">
				<h2>
					<?php
					$this->render_label_with_tip(
						__( 'Administrator Accounts', 'pulseinspector' ),
						__( 'Alerts you whenever a new WordPress user is granted the Administrator role outside your approved roster.', 'pulseinspector' )
					);
					?>
				</h2>
				<div>
					<?php
					if ( ! empty( $new_admins ) ) {
						$this->render_pill(
							'err',
							sprintf(
								/* translators: %d: Number of unapproved administrator accounts. */
								__( '%d Unapproved Admin(s)', 'pulseinspector' ),
								count( $new_admins )
							)
						);
					} else {
						$this->render_pill( 'ok', __( 'Roster Approved', 'pulseinspector' ) );
					}
					?>
				</div>
			</div>

			<?php if ( ! empty( $new_admins ) ) : ?>
				<div class="pulseinspector-inline-alert pulseinspector-inline-alert-err">
					<?php esc_html_e( 'One or more administrator accounts are not in your approved baseline. If you did not create them, remove them immediately under Users and rotate all passwords.', 'pulseinspector' ); ?>
				</div>
			<?php endif; ?>

			<table class="widefat striped pulseinspector-mini-table">
				<thead>
					<tr>
						<th class="pulseinspector-id-col"><?php esc_html_e( 'ID', 'pulseinspector' ); ?></th>
						<th><?php esc_html_e( 'Username', 'pulseinspector' ); ?></th>
						<th><?php esc_html_e( 'Status', 'pulseinspector' ); ?></th>
					</tr>
				</thead>
				<tbody>
					<?php foreach ( $current_admins as $admin ) : ?>
						<?php
						if ( ! is_array( $admin ) ) {
							continue;
						}
						$uid    = (int) ( $admin['id'] ?? 0 );
						$login  = (string) ( $admin['login'] ?? '' );
						$is_new = isset( $new_ids[ $uid ] );
						?>
						<tr>
							<td class="pulseinspector-id-col"><code>#<?php echo esc_html( (string) $uid ); ?></code></td>
							<td><strong><?php echo esc_html( $login ); ?></strong></td>
							<td>
								<?php
								if ( $is_new ) {
									$this->render_pill( 'err', __( 'Unapproved (New)', 'pulseinspector' ) );
								} else {
									$this->render_pill( 'ok', __( 'Approved', 'pulseinspector' ) );
								}
								?>
							</td>
						</tr>
					<?php endforeach; ?>
				</tbody>
			</table>

			<?php if ( ! empty( $removed_admins ) ) : ?>
				<div class="pulseinspector-meta">
					<?php
					$removed_logins = array();
					foreach ( $removed_admins as $ra ) {
						if ( is_array( $ra ) && ! empty( $ra['login'] ) ) {
							$removed_logins[] = (string) $ra['login'];
						}
					}
					if ( ! empty( $removed_logins ) ) {
						printf(
							/* translators: %s: Comma-separated logins of previously approved admins no longer holding administrator role. */
							esc_html__( 'Previously approved admins removed: %s', 'pulseinspector' ),
							esc_html( implode( ', ', $removed_logins ) )
						);
					}
					?>
				</div>
			<?php endif; ?>

			<div class="pulseinspector-actions">
				<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" class="pulseinspector-inline-form">
					<input type="hidden" name="action" value="pulseinspector_approve_admins" />
					<?php wp_nonce_field( $this->nonce_action, $this->nonce_field ); ?>
					<button type="submit" class="button <?php echo esc_attr( ! empty( $new_admins ) ? 'button-primary' : 'button-secondary' ); ?> button-small">
						<?php esc_html_e( 'Approve Current Admin List', 'pulseinspector' ); ?>
					</button>
				</form>
			</div>
		</div>
		<?php
	}

	/**
	 * Renders Block 1: WordPress Core Checksums Verification.
	 *
	 * @param array<string, mixed> $core Core checksums result.
	 * @return void
	 */
	private function render_core_checksums_card( array $core ): void {
		$status         = (string) ( $core['status'] ?? 'unavailable' );
		$reason         = (string) ( $core['reason'] ?? '' );
		$wp_version     = (string) ( $core['wp_version'] ?? get_bloginfo( 'version' ) );
		$locale         = (string) ( $core['locale'] ?? 'en_US' );
		$checked_count  = (int) ( $core['checked_count'] ?? 0 );
		$modified_files = isset( $core['modified_files'] ) && is_array( $core['modified_files'] ) ? $core['modified_files'] : array();
		$missing_files  = isset( $core['missing_files'] ) && is_array( $core['missing_files'] ) ? $core['missing_files'] : array();
		$modified_total = (int) ( $core['modified_total'] ?? 0 );
		$missing_total  = (int) ( $core['missing_total'] ?? 0 );
		?>
		<div class="pulseinspector-card">
			<div class="pulseinspector-card-head">
				<h2>
					<?php
					$this->render_label_with_tip(
						__( 'WordPress Core Checksums', 'pulseinspector' ),
						__( 'Compares your WordPress core files against official reference checksums published by WordPress.org (cached for 12 hours). Modified core files can indicate tampering or an incomplete update.', 'pulseinspector' )
					);
					?>
				</h2>
				<div>
					<?php
					if ( 'ok' === $status ) {
						$this->render_pill( 'ok', __( 'Core Verified', 'pulseinspector' ) );
					} elseif ( 'err' === $status ) {
						$this->render_pill( 'err', __( 'Mismatch Detected', 'pulseinspector' ) );
					} elseif ( 'warn' === $status ) {
						$this->render_pill( 'warn', __( 'Partial Verification', 'pulseinspector' ) );
					} else {
						$this->render_pill( 'info', __( 'API Unavailable / Unlisted Build', 'pulseinspector' ) );
					}
					?>
				</div>
			</div>

			<div class="pulseinspector-meta">
				<?php
				printf(
					/* translators: 1: WordPress version, 2: Site locale. */
					esc_html__( 'Installed WordPress: %1$s (%2$s)', 'pulseinspector' ),
					esc_html( $wp_version ),
					esc_html( $locale )
				);
				?>
			</div>

			<?php if ( 'unavailable' === $status ) : ?>
				<p class="pulseinspector-rec">
					<?php
					if ( 'unsupported_version' === $reason ) {
						esc_html_e( 'WordPress.org does not publish official checksums for this exact build/locale yet (typical for development, nightly, or brand-new releases). All other local Integrity Watchdog checks remain fully active.', 'pulseinspector' );
					} else {
						esc_html_e( 'Could not reach api.wordpress.org within the 10-second timeout. Your local critical-file, uploads, administrator, and PHP directive checks still completed normally.', 'pulseinspector' );
					}
					?>
				</p>
			<?php elseif ( 'ok' === $status ) : ?>
				<p class="pulseinspector-rec">
					<?php
					printf(
						/* translators: %s: Number of verified WordPress core files. */
						esc_html__( 'Verified %s WordPress core files against official WordPress.org checksums with zero mismatches.', 'pulseinspector' ),
						esc_html( number_format_i18n( $checked_count ) )
					);
					?>
				</p>
			<?php else : ?>
				<p class="pulseinspector-rec">
					<?php
					printf(
						/* translators: 1: Checked files count, 2: Modified files count, 3: Missing files count. */
						esc_html__( 'Checked %1$s files: %2$d modified, %3$d missing.', 'pulseinspector' ),
						esc_html( number_format_i18n( $checked_count ) ),
						(int) $modified_total,
						(int) $missing_total
					);
					?>
				</p>

				<?php if ( ! empty( $modified_files ) ) : ?>
					<h3 class="pulseinspector-subhead"><?php esc_html_e( 'Modified Core Files', 'pulseinspector' ); ?></h3>
					<ul class="pulseinspector-code-list">
						<?php foreach ( $modified_files as $path ) : ?>
							<li><code><?php echo esc_html( (string) $path ); ?></code></li>
						<?php endforeach; ?>
					</ul>
				<?php endif; ?>

				<?php if ( ! empty( $missing_files ) ) : ?>
					<h3 class="pulseinspector-subhead"><?php esc_html_e( 'Missing Core Files', 'pulseinspector' ); ?></h3>
					<ul class="pulseinspector-code-list">
						<?php foreach ( $missing_files as $path ) : ?>
							<li><code><?php echo esc_html( (string) $path ); ?></code></li>
						<?php endforeach; ?>
					</ul>
				<?php endif; ?>
			<?php endif; ?>
		</div>
		<?php
	}

	/**
	 * Renders Block 5: Dangerous PHP Directives.
	 *
	 * @param array<string, mixed> $php_dir PHP directives check result.
	 * @return void
	 */
	private function render_php_directives_card( array $php_dir ): void {
		$has_prepend = ! empty( $php_dir['auto_prepend_set'] );
		$has_append  = ! empty( $php_dir['auto_append_set'] );
		$prepend_val = (string) ( $php_dir['auto_prepend_value'] ?? '' );
		$append_val  = (string) ( $php_dir['auto_append_value'] ?? '' );
		?>
		<div class="pulseinspector-card-head">
			<h2>
				<?php
				$this->render_label_with_tip(
					__( 'Dangerous PHP Directives', 'pulseinspector' ),
					__( 'Checks ini_get("auto_prepend_file") and ini_get("auto_append_file"). Attackers often abuse .user.ini or php.ini to silently inject malware into every PHP request.', 'pulseinspector' )
				);
				?>
			</h2>
			<div>
				<?php
				if ( $has_prepend || $has_append ) {
					$this->render_pill( 'err', __( 'Directive Configured', 'pulseinspector' ) );
				} else {
					$this->render_pill( 'ok', __( 'Clean (None Set)', 'pulseinspector' ) );
				}
				?>
			</div>
		</div>

		<table class="widefat striped pulseinspector-table">
			<tbody>
				<tr>
					<th><code>auto_prepend_file</code></th>
					<td>
						<?php if ( $has_prepend ) : ?>
							<?php $this->render_pill( 'err', __( 'Active', 'pulseinspector' ) ); ?>
							<code><?php echo esc_html( $prepend_val ); ?></code>
							<div class="pulseinspector-rec">
								<?php esc_html_e( 'Verify that this file belongs to a trusted WAF or host module. Unknown auto_prepend_file entries in .user.ini or php.ini are frequently used for persistent PHP backdoors.', 'pulseinspector' ); ?>
							</div>
						<?php else : ?>
							<?php $this->render_pill( 'ok', __( 'Not Set', 'pulseinspector' ) ); ?>
						<?php endif; ?>
					</td>
				</tr>
				<tr>
					<th><code>auto_append_file</code></th>
					<td>
						<?php if ( $has_append ) : ?>
							<?php $this->render_pill( 'err', __( 'Active', 'pulseinspector' ) ); ?>
							<code><?php echo esc_html( $append_val ); ?></code>
							<div class="pulseinspector-rec">
								<?php esc_html_e( 'Verify that this file is intentional. Unexpected auto_append_file directives can inject spam or malware into every HTML response.', 'pulseinspector' ); ?>
							</div>
						<?php else : ?>
							<?php $this->render_pill( 'ok', __( 'Not Set', 'pulseinspector' ) ); ?>
						<?php endif; ?>
					</td>
				</tr>
			</tbody>
		</table>
		<?php
	}

	/**
	 * Renders a colored status pill.
	 *
	 * @param string $status One of: ok, warn, err, info, neutral.
	 * @param string $label  Badge text.
	 * @return void
	 */
	private function render_pill( string $status, string $label ): void {
		$map   = array(
			'ok'      => 'pulseinspector-pill-ok',
			'warn'    => 'pulseinspector-pill-warn',
			'err'     => 'pulseinspector-pill-err',
			'info'    => 'pulseinspector-pill-info',
			'neutral' => 'pulseinspector-pill-neutral',
		);
		$class = isset( $map[ $status ] ) ? $map[ $status ] : 'pulseinspector-pill-neutral';
		?>
		<span class="pulseinspector-pill <?php echo esc_attr( $class ); ?>"><?php echo esc_html( $label ); ?></span>
		<?php
	}

	/**
	 * Renders a label with a pure-CSS ? tooltip glued to the last word.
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
