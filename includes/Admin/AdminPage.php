<?php
/**
 * Tabbed Admin UI for PulseInspector: Shield at the Edge, Diagnostics & Environment, and Event Log.
 *
 * @package PulseInspector\Admin
 */

namespace PulseInspector\Admin;

use PulseInspector\Core\Environment;
use PulseInspector\Core\I18n;
use PulseInspector\Core\Logger;
use PulseInspector\Core\Plugin;
use PulseInspector\Modules\Integrity\CriticalFilesWatcher;
use PulseInspector\Modules\Integrity\IntegrityModule;
use PulseInspector\Modules\Radar\BackgroundAudit;
use PulseInspector\Modules\Radar\MetricsRepository;
use PulseInspector\Modules\Radar\PluginProfiler;
use PulseInspector\Modules\Radar\RadarModule;
use PulseInspector\Modules\Shield\LoginLimiter;
use PulseInspector\Modules\Shield\ShieldModule;

defined( 'ABSPATH' ) || exit;

/**
 * Class AdminPage
 */
final class AdminPage {

	/**
	 * Top-level admin menu slug.
	 *
	 * @var string
	 */
	private const MENU_SLUG = 'pulseinspector';

	/**
	 * Nonce action for admin POST handlers.
	 *
	 * @var string
	 */
	private const NONCE_ACTION = 'pulseinspector_admin_action';

	/**
	 * Nonce form field name.
	 *
	 * @var string
	 */
	private const NONCE_FIELD = 'pulseinspector_nonce';

	/**
	 * Allowlisted admin tabs.
	 *
	 * @var array<int, string>
	 */
	private const ALLOWED_TABS = array(
		'health',
		'shield',
		'integrity',
		'diagnostics',
		'events',
	);

	/**
	 * Core plugin container instance.
	 *
	 * @var Plugin
	 */
	private Plugin $plugin;

	/**
	 * Registered admin page hook suffix.
	 *
	 * @var string
	 */
	private string $page_hook = '';

	/**
	 * Constructor.
	 *
	 * @param Plugin $plugin Core plugin container.
	 */
	public function __construct( Plugin $plugin ) {
		$this->plugin = $plugin;
	}

	/**
	 * Registers admin menu, asset enqueueing, and authenticated POST action handlers.
	 *
	 * @return void
	 */
	public function register_hooks(): void {
		add_action( 'admin_menu', array( $this, 'register_menu' ) );
		add_action( 'admin_enqueue_scripts', array( $this, 'enqueue_assets' ) );

		add_action( 'admin_post_pulseinspector_crash_test', array( $this, 'handle_crash_test' ) );
		add_action( 'admin_post_pulseinspector_confirm_rollback', array( $this, 'handle_confirm_rollback' ) );
		add_action( 'admin_post_pulseinspector_manual_rollback', array( $this, 'handle_manual_rollback' ) );
		add_action( 'admin_post_pulseinspector_prune_logs', array( $this, 'handle_prune_logs' ) );
		add_action( 'admin_post_pulseinspector_refresh_snapshot', array( $this, 'handle_refresh_snapshot' ) );
		add_action( 'admin_post_pulseinspector_save_stack', array( $this, 'handle_save_stack' ) );
		add_action( 'admin_post_pulseinspector_save_language', array( $this, 'handle_save_language' ) );
		add_action( 'admin_post_pulseinspector_apply_preset', array( $this, 'handle_apply_preset' ) );
		add_action( 'admin_post_pulseinspector_disable_shield', array( $this, 'handle_disable_shield' ) );
		add_action( 'admin_post_pulseinspector_save_whitelist', array( $this, 'handle_save_whitelist' ) );
		add_action( 'admin_post_pulseinspector_toggle_radar', array( $this, 'handle_toggle_radar' ) );
		add_action( 'admin_post_pulseinspector_save_radar_settings', array( $this, 'handle_save_radar_settings' ) );
		add_action( 'admin_post_pulseinspector_run_benchmark', array( $this, 'handle_run_benchmark' ) );
		add_action( 'admin_post_pulseinspector_refresh_audit', array( $this, 'handle_refresh_audit' ) );
		add_action( 'admin_post_pulseinspector_toggle_integrity', array( $this, 'handle_toggle_integrity' ) );
		add_action( 'admin_post_pulseinspector_run_integrity_scan', array( $this, 'handle_run_integrity_scan' ) );
		add_action( 'admin_post_pulseinspector_accept_file_baseline', array( $this, 'handle_accept_file_baseline' ) );
		add_action( 'admin_post_pulseinspector_approve_admins', array( $this, 'handle_approve_admins' ) );
	}

	/**
	 * Registers the PulseInspector menu item in wp-admin.
	 *
	 * @return void
	 */
	public function register_menu(): void {
		$hook = add_menu_page(
			__( 'PulseInspector', 'pulseinspector' ),
			__( 'PulseInspector', 'pulseinspector' ),
			'manage_options',
			self::MENU_SLUG,
			array( $this, 'render_page' ),
			'dashicons-shield-alt',
			80
		);

		$this->page_hook = is_string( $hook ) ? $hook : '';
	}

	/**
	 * Enqueues local admin styles strictly on the PulseInspector admin screen.
	 *
	 * @param string $hook_suffix Current admin page hook suffix.
	 * @return void
	 */
	public function enqueue_assets( string $hook_suffix ): void {
		if ( '' === $this->page_hook || $hook_suffix !== $this->page_hook ) {
			return;
		}

		wp_enqueue_style(
			'pulseinspector-admin',
			PULSEINSPECTOR_URL . 'assets/css/admin.css',
			array(),
			PULSEINSPECTOR_VERSION . '.42'
		);

		if ( 'health' === $this->get_current_tab() ) {
			wp_enqueue_script(
				'pulseinspector-dashboard',
				PULSEINSPECTOR_URL . 'assets/js/dashboard.js',
				array(),
				PULSEINSPECTOR_VERSION . '.42',
				true
			);

			$repo = new MetricsRepository();
			wp_localize_script(
				'pulseinspector-dashboard',
				'pulseinspectorDashboard',
				array(
					'restUrl'        => esc_url_raw( rest_url( RestController::REST_NAMESPACE ) ),
					'nonce'          => wp_create_nonce( 'wp_rest' ),
					'initialMetrics' => $repo->get_series( '24h' ),
					'i18n'           => array(
						'emptyTrafficTitle' => __( 'Waiting for traffic data', 'pulseinspector' ),
						'emptyTrafficDesc'  => __( 'Enable Load Radar and browse a few pages; hourly buckets appear here with zero per-hit DB writes.', 'pulseinspector' ),
						'emptyPerfTitle'    => __( 'No PHP/RAM samples yet', 'pulseinspector' ),
						'emptyPerfDesc'     => __( 'Passive sampling records 1 in N visits without adding load. Lower the sampling rate to see data faster.', 'pulseinspector' ),
						'chartTrafficAria'  => __( 'Traffic, bots, and blocked load chart', 'pulseinspector' ),
						'chartPerfAria'     => __( 'Average PHP generation time and peak RAM chart', 'pulseinspector' ),
						'hits'              => __( 'Hits', 'pulseinspector' ),
						'bots'              => __( 'Bots', 'pulseinspector' ),
						'blocked'           => __( 'Blocked', 'pulseinspector' ),
						'running'           => __( 'Running...', 'pulseinspector' ),
						'theme'             => __( 'Theme', 'pulseinspector' ),
						'unitMs'            => __( 'ms', 'pulseinspector' ),
						'unitMb'            => __( 'MB', 'pulseinspector' ),
						'unitKb'            => __( 'KB', 'pulseinspector' ),
						'hooks'             => __( 'hooks', 'pulseinspector' ),
						/* translators: 1: Baseline ms, 2: Peak RAM MB, 3: SQL queries count. */
						'benchmarkMeta'     => __( 'Baseline: %1$s ms | Peak RAM: %2$s MB | SQL: %3$s', 'pulseinspector' ),
					),
				)
			);
		}
	}

	/**
	 * Handles the controlled SafeRollback crash test action.
	 *
	 * @return void
	 */
	public function handle_crash_test(): void {
		$this->authorize_action();

		$result = $this->plugin->get_safe_rollback()->run_crash_test();

		$this->set_notice(
			! empty( $result['passed'] ) ? 'success' : 'warning',
			(string) ( $result['message'] ?? __( 'Crash test finished.', 'pulseinspector' ) )
		);

		$this->redirect_back( 'diagnostics' );
	}

	/**
	 * Handles confirmation of pending SafeRollback .htaccess changes.
	 *
	 * @return void
	 */
	public function handle_confirm_rollback(): void {
		$this->authorize_action();

		$result = $this->plugin->get_safe_rollback()->confirm();
		delete_transient( 'pulseinspector_emergency_url_' . get_current_user_id() );

		$this->set_notice(
			! empty( $result['success'] ) ? 'success' : 'error',
			(string) ( $result['message'] ?? __( 'Confirmation processed.', 'pulseinspector' ) )
		);

		$this->redirect_back( $this->get_posted_tab( 'shield' ) );
	}

	/**
	 * Handles manual rollback of .htaccess changes.
	 *
	 * @return void
	 */
	public function handle_manual_rollback(): void {
		$this->authorize_action();

		$result = $this->plugin->get_safe_rollback()->rollback( 'manual' );
		delete_transient( 'pulseinspector_emergency_url_' . get_current_user_id() );

		$this->set_notice(
			! empty( $result['success'] ) ? 'success' : 'error',
			(string) ( $result['message'] ?? __( 'Rollback processed.', 'pulseinspector' ) )
		);

		$this->redirect_back( $this->get_posted_tab( 'shield' ) );
	}

	/**
	 * Handles manual event log rotation.
	 *
	 * @return void
	 */
	public function handle_prune_logs(): void {
		$this->authorize_action();

		$deleted = $this->plugin->get_logger()->prune();

		$this->set_notice(
			'success',
			sprintf(
				/* translators: %d: Number of pruned event rows. */
				__( 'Log rotation completed. Removed %d expired or excess event rows.', 'pulseinspector' ),
				$deleted
			)
		);

		$this->redirect_back( 'events' );
	}

	/**
	 * Handles manual refresh of the stored environment snapshot and active static asset probe.
	 *
	 * @return void
	 */
	public function handle_refresh_snapshot(): void {
		$this->authorize_action();

		$this->plugin->get_environment()->capture_snapshot();

		$this->set_notice(
			'success',
			__( 'Environment snapshot and active static asset tests refreshed.', 'pulseinspector' )
		);

		$this->redirect_back( 'diagnostics' );
	}

	/**
	 * Handles saving the manual server stack override in pulseinspector_settings.
	 *
	 * @return void
	 */
	public function handle_save_stack(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die(
				esc_html__( 'You do not have permission to perform this action.', 'pulseinspector' ),
				esc_html__( 'Forbidden', 'pulseinspector' ),
				array( 'response' => 403 )
			);
		}

		check_admin_referer( self::NONCE_ACTION, self::NONCE_FIELD );

		$raw_stack = isset( $_POST['pulseinspector_server_stack'] ) && is_string( $_POST['pulseinspector_server_stack'] )
			? sanitize_key( wp_unslash( $_POST['pulseinspector_server_stack'] ) )
			: 'auto';

		$saved = Plugin::set_server_stack_override( $raw_stack );
		$this->plugin->get_environment()->capture_snapshot();

		$this->plugin->get_logger()->log(
			'info',
			'admin',
			'server_stack_updated',
			sprintf( 'Server stack setting updated to %s.', $saved ),
			array( 'stack' => $saved )
		);

		$options = Environment::get_stack_options();
		$label   = isset( $options[ $saved ] ) ? $options[ $saved ] : $saved;

		$this->set_notice(
			'success',
			sprintf(
				/* translators: %s: Selected server stack label. */
				__( 'Server stack setting saved: %s.', 'pulseinspector' ),
				$label
			)
		);

		$this->redirect_back( 'diagnostics' );
	}

	/**
	 * Handles saving the interface language preference in pulseinspector_settings.
	 *
	 * @return void
	 */
	public function handle_save_language(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die(
				esc_html__( 'You do not have permission to perform this action.', 'pulseinspector' ),
				esc_html__( 'Forbidden', 'pulseinspector' ),
				array( 'response' => 403 )
			);
		}

		check_admin_referer( self::NONCE_ACTION, self::NONCE_FIELD );

		$raw_lang = isset( $_POST['pulseinspector_ui_language'] ) && is_string( $_POST['pulseinspector_ui_language'] )
			? sanitize_text_field( wp_unslash( $_POST['pulseinspector_ui_language'] ) )
			: 'auto';

		$saved = Plugin::set_ui_language( $raw_lang );

		// Reload translations immediately so the confirmation notice appears in the chosen language.
		$i18n = new I18n();
		$i18n->load_translations();

		$options = I18n::get_language_options();
		$label   = isset( $options[ $saved ] ) ? $options[ $saved ] : $saved;

		$this->set_notice(
			'success',
			sprintf(
				/* translators: %s: Selected interface language label. */
				__( 'Interface language updated: %s.', 'pulseinspector' ),
				$label
			)
		);

		$this->redirect_back( $this->get_posted_tab( 'shield' ) );
	}

	/**
	 * Handles 1-click Shield preset activation through SafeRollback.
	 *
	 * @return void
	 */
	public function handle_apply_preset(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die(
				esc_html__( 'You do not have permission to perform this action.', 'pulseinspector' ),
				esc_html__( 'Forbidden', 'pulseinspector' ),
				array( 'response' => 403 )
			);
		}

		check_admin_referer( self::NONCE_ACTION, self::NONCE_FIELD );

		$preset_key = isset( $_POST['pulseinspector_preset'] ) && is_string( $_POST['pulseinspector_preset'] )
			? sanitize_key( wp_unslash( $_POST['pulseinspector_preset'] ) )
			: '';

		$result = ShieldModule::apply_preset( $preset_key, $this->plugin );

		if ( ! empty( $result['success'] ) && ! empty( $result['emergency_url'] ) ) {
			set_transient(
				'pulseinspector_emergency_url_' . get_current_user_id(),
				(string) $result['emergency_url'],
				600
			);
		}

		$this->set_notice(
			! empty( $result['success'] ) ? 'success' : 'error',
			(string) ( $result['message'] ?? __( 'Shield preset action finished.', 'pulseinspector' ) )
		);

		$this->redirect_back( 'shield' );
	}

	/**
	 * Handles disabling the Shield module and cleanly stripping # BEGIN PulseInspector from .htaccess.
	 *
	 * @return void
	 */
	public function handle_disable_shield(): void {
		$this->authorize_action();

		$result = ShieldModule::disable( $this->plugin );
		delete_transient( 'pulseinspector_emergency_url_' . get_current_user_id() );

		$this->set_notice(
			! empty( $result['success'] ) ? 'success' : 'warning',
			(string) ( $result['message'] ?? __( 'Shield disabled.', 'pulseinspector' ) )
		);

		$this->redirect_back( 'shield' );
	}

	/**
	 * Handles saving the custom Shield User-Agent whitelist.
	 *
	 * @return void
	 */
	public function handle_save_whitelist(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die(
				esc_html__( 'You do not have permission to perform this action.', 'pulseinspector' ),
				esc_html__( 'Forbidden', 'pulseinspector' ),
				array( 'response' => 403 )
			);
		}

		check_admin_referer( self::NONCE_ACTION, self::NONCE_FIELD );

		$raw = isset( $_POST['pulseinspector_bot_whitelist'] ) && is_string( $_POST['pulseinspector_bot_whitelist'] )
			? sanitize_textarea_field( wp_unslash( $_POST['pulseinspector_bot_whitelist'] ) )
			: '';

		$result = ShieldModule::save_bot_whitelist( $raw, $this->plugin );

		$this->set_notice(
			! empty( $result['success'] ) ? 'success' : 'error',
			(string) ( $result['message'] ?? __( 'User-Agent whitelist processed.', 'pulseinspector' ) )
		);

		$this->redirect_back( 'shield' );
	}

	/**
	 * Handles enabling or disabling the Load Radar module.
	 *
	 * @return void
	 */
	public function handle_toggle_radar(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die(
				esc_html__( 'You do not have permission to perform this action.', 'pulseinspector' ),
				esc_html__( 'Forbidden', 'pulseinspector' ),
				array( 'response' => 403 )
			);
		}

		check_admin_referer( self::NONCE_ACTION, self::NONCE_FIELD );

		$mode = isset( $_POST['pulseinspector_radar_mode'] ) && is_string( $_POST['pulseinspector_radar_mode'] )
			? sanitize_key( wp_unslash( $_POST['pulseinspector_radar_mode'] ) )
			: 'enable';

		if ( 'disable' === $mode ) {
			RadarModule::disable( $this->plugin );
			$this->set_notice( 'success', __( 'Load Radar module disabled.', 'pulseinspector' ) );
		} else {
			RadarModule::enable( $this->plugin );
			$this->set_notice( 'success', __( 'Load Radar module enabled.', 'pulseinspector' ) );
		}

		$this->redirect_back( 'health' );
	}

	/**
	 * Handles saving Load Radar sampling rate in pulseinspector_settings.
	 *
	 * @return void
	 */
	public function handle_save_radar_settings(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die(
				esc_html__( 'You do not have permission to perform this action.', 'pulseinspector' ),
				esc_html__( 'Forbidden', 'pulseinspector' ),
				array( 'response' => 403 )
			);
		}

		check_admin_referer( self::NONCE_ACTION, self::NONCE_FIELD );

		$raw_rate = isset( $_POST['pulseinspector_sample_rate'] ) ? absint( $_POST['pulseinspector_sample_rate'] ) : 50;
		$saved    = RadarModule::set_sample_rate( $raw_rate );

		$this->set_notice(
			'success',
			sprintf(
				/* translators: %d: Sampling rate (1 in N requests). */
				__( 'Load Radar sampling rate updated: 1 in %d requests.', 'pulseinspector' ),
				$saved
			)
		);

		$this->redirect_back( 'health' );
	}

	/**
	 * Handles non-JS fallback for manual plugin benchmark.
	 *
	 * @return void
	 */
	public function handle_run_benchmark(): void {
		$this->authorize_action();

		$profiler = new PluginProfiler( $this->plugin->get_logger() );
		$profiler->run();

		$this->set_notice( 'success', __( 'Plugin & theme benchmark completed.', 'pulseinspector' ) );
		$this->redirect_back( 'health' );
	}

	/**
	 * Handles non-JS fallback for refreshing Bucket 3/4 audit snapshot.
	 *
	 * @return void
	 */
	public function handle_refresh_audit(): void {
		$this->authorize_action();

		$repo  = new MetricsRepository();
		$audit = new BackgroundAudit( $this->plugin->get_logger(), $repo );
		$audit->run( true );

		$this->set_notice( 'success', __( 'Background & database audit refreshed.', 'pulseinspector' ) );
		$this->redirect_back( 'health' );
	}

	/**
	 * Handles enabling or disabling the Integrity Watchdog module.
	 *
	 * @return void
	 */
	public function handle_toggle_integrity(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die(
				esc_html__( 'You do not have permission to perform this action.', 'pulseinspector' ),
				esc_html__( 'Forbidden', 'pulseinspector' ),
				array( 'response' => 403 )
			);
		}

		check_admin_referer( self::NONCE_ACTION, self::NONCE_FIELD );

		$mode = isset( $_POST['pulseinspector_integrity_mode'] ) && is_string( $_POST['pulseinspector_integrity_mode'] )
			? sanitize_key( wp_unslash( $_POST['pulseinspector_integrity_mode'] ) )
			: 'enable';

		if ( 'disable' === $mode ) {
			IntegrityModule::disable( $this->plugin );
			$this->set_notice( 'success', __( 'Integrity Watchdog daily monitoring disabled.', 'pulseinspector' ) );
		} else {
			IntegrityModule::enable( $this->plugin );
			$this->set_notice( 'success', __( 'Integrity Watchdog enabled and initial baseline scan completed.', 'pulseinspector' ) );
		}

		$this->redirect_back( 'integrity' );
	}

	/**
	 * Handles manual full 5-block Integrity Watchdog scan.
	 *
	 * @return void
	 */
	public function handle_run_integrity_scan(): void {
		$this->authorize_action();

		$report = IntegrityModule::run_full_scan( $this->plugin, true, true );
		$alerts = (int) ( $report['alert_count'] ?? 0 );

		if ( $alerts > 0 ) {
			$this->set_notice(
				'warning',
				sprintf(
					/* translators: %d: Number of detected integrity alerts. */
					__( 'Integrity Watchdog scan finished: %d issue(s) require your review.', 'pulseinspector' ),
					$alerts
				)
			);
		} else {
			$this->set_notice( 'success', __( 'Integrity Watchdog scan finished with zero security alerts.', 'pulseinspector' ) );
		}

		$this->redirect_back( 'integrity' );
	}

	/**
	 * Handles accepting new SHA-256 baseline(s) for critical files.
	 *
	 * @return void
	 */
	public function handle_accept_file_baseline(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die(
				esc_html__( 'You do not have permission to perform this action.', 'pulseinspector' ),
				esc_html__( 'Forbidden', 'pulseinspector' ),
				array( 'response' => 403 )
			);
		}

		check_admin_referer( self::NONCE_ACTION, self::NONCE_FIELD );

		$raw_key = isset( $_POST['pulseinspector_file_key'] ) && is_string( $_POST['pulseinspector_file_key'] )
			? sanitize_text_field( wp_unslash( $_POST['pulseinspector_file_key'] ) )
			: '';

		$file_key = in_array( $raw_key, CriticalFilesWatcher::MONITORED_FILES, true ) ? $raw_key : null;
		$result   = IntegrityModule::accept_file_baseline( $this->plugin, $file_key );
		$updated  = isset( $result['updated'] ) && is_array( $result['updated'] ) ? $result['updated'] : array();

		if ( ! empty( $updated ) ) {
			$this->set_notice(
				'success',
				sprintf(
					/* translators: %s: Comma-separated critical filenames. */
					__( 'Accepted new SHA-256 baseline for: %s.', 'pulseinspector' ),
					implode( ', ', $updated )
				)
			);
		} else {
			$this->set_notice( 'warning', __( 'No monitored file baseline could be updated.', 'pulseinspector' ) );
		}

		$this->redirect_back( 'integrity' );
	}

	/**
	 * Handles approving the current WordPress administrator list as trusted baseline.
	 *
	 * @return void
	 */
	public function handle_approve_admins(): void {
		$this->authorize_action();

		$result = IntegrityModule::approve_admins_baseline( $this->plugin );
		$count  = isset( $result['approved'] ) && is_array( $result['approved'] ) ? count( $result['approved'] ) : 0;

		$this->set_notice(
			'success',
			sprintf(
				/* translators: %d: Number of approved administrator accounts. */
				__( 'Approved current administrator roster (%d account(s)).', 'pulseinspector' ),
				$count
			)
		);

		$this->redirect_back( 'integrity' );
	}

	/**
	 * Renders the PulseInspector tabbed admin screen.
	 *
	 * @return void
	 */
	public function render_page(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die(
				esc_html__( 'You do not have sufficient permissions to access this page.', 'pulseinspector' ),
				esc_html__( 'Forbidden', 'pulseinspector' ),
				array( 'response' => 403 )
			);
		}

		$active_tab = $this->get_current_tab();
		$env        = $this->plugin->get_environment()->get_report( true );
		$rollback   = $this->plugin->get_safe_rollback()->get_state();
		$settings   = Plugin::get_settings();
		$notice     = $this->pop_notice();
		$health     = $this->compute_health_status( $env, $rollback );
		?>
		<div class="wrap pulseinspector-wrap">
			<div class="pulseinspector-header">
				<div class="pulseinspector-header-title">
					<h1><?php esc_html_e( 'PulseInspector', 'pulseinspector' ); ?></h1>
					<span class="pulseinspector-version">
						<?php
						printf(
							/* translators: %s: Installed PulseInspector plugin version. */
							esc_html__( 'v%s', 'pulseinspector' ),
							esc_html( PULSEINSPECTOR_VERSION )
						);
						?>
					</span>
				</div>

				<div class="pulseinspector-header-controls">
					<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" class="pulseinspector-lang-form">
						<input type="hidden" name="action" value="pulseinspector_save_language" />
						<input type="hidden" name="pulseinspector_tab" value="<?php echo esc_attr( $active_tab ); ?>" />
						<?php wp_nonce_field( self::NONCE_ACTION, self::NONCE_FIELD ); ?>
						<label for="pulseinspector-ui-language" class="pulseinspector-lang-label">
							<?php esc_html_e( 'Language:', 'pulseinspector' ); ?>
						</label>
						<select id="pulseinspector-ui-language" name="pulseinspector_ui_language" class="pulseinspector-select-sm">
							<?php foreach ( I18n::get_language_options() as $lang_key => $lang_label ) : ?>
								<option
									value="<?php echo esc_attr( $lang_key ); ?>"
									<?php selected( (string) $settings['ui_language'], $lang_key ); ?>
								>
									<?php echo esc_html( $lang_label ); ?>
								</option>
							<?php endforeach; ?>
						</select>
						<button type="submit" class="button button-secondary button-small">
							<?php esc_html_e( 'Apply', 'pulseinspector' ); ?>
						</button>
					</form>

					<div class="pulseinspector-badge pulseinspector-badge-<?php echo esc_attr( $health['level'] ); ?>">
						<span class="pulseinspector-dot" aria-hidden="true"></span>
						<span><?php echo esc_html( $health['label'] ); ?></span>
					</div>
				</div>
			</div>

			<?php if ( null !== $notice ) : ?>
				<div class="notice notice-<?php echo esc_attr( $notice['type'] ); ?> is-dismissible">
					<p><?php echo esc_html( $notice['message'] ); ?></p>
				</div>
			<?php endif; ?>

			<?php $this->render_confirmation_banner( $rollback, $active_tab ); ?>

			<nav class="nav-tab-wrapper pulseinspector-tabs" aria-label="<?php esc_attr_e( 'PulseInspector Sections', 'pulseinspector' ); ?>">
				<a
					href="<?php echo esc_url( admin_url( 'admin.php?page=' . self::MENU_SLUG . '&tab=health' ) ); ?>"
					class="nav-tab <?php echo esc_attr( 'health' === $active_tab ? 'nav-tab-active' : '' ); ?>"
				>
					<?php esc_html_e( 'Health Dashboard', 'pulseinspector' ); ?>
				</a>
				<a
					href="<?php echo esc_url( admin_url( 'admin.php?page=' . self::MENU_SLUG . '&tab=shield' ) ); ?>"
					class="nav-tab <?php echo esc_attr( 'shield' === $active_tab ? 'nav-tab-active' : '' ); ?>"
				>
					<?php esc_html_e( 'Shield at the Edge', 'pulseinspector' ); ?>
				</a>
				<a
					href="<?php echo esc_url( admin_url( 'admin.php?page=' . self::MENU_SLUG . '&tab=integrity' ) ); ?>"
					class="nav-tab <?php echo esc_attr( 'integrity' === $active_tab ? 'nav-tab-active' : '' ); ?>"
				>
					<?php esc_html_e( 'Integrity Watchdog', 'pulseinspector' ); ?>
				</a>
				<a
					href="<?php echo esc_url( admin_url( 'admin.php?page=' . self::MENU_SLUG . '&tab=diagnostics' ) ); ?>"
					class="nav-tab <?php echo esc_attr( 'diagnostics' === $active_tab ? 'nav-tab-active' : '' ); ?>"
				>
					<?php esc_html_e( 'Diagnostics & Environment', 'pulseinspector' ); ?>
				</a>
				<a
					href="<?php echo esc_url( admin_url( 'admin.php?page=' . self::MENU_SLUG . '&tab=events' ) ); ?>"
					class="nav-tab <?php echo esc_attr( 'events' === $active_tab ? 'nav-tab-active' : '' ); ?>"
				>
					<?php esc_html_e( 'Event Log', 'pulseinspector' ); ?>
				</a>
			</nav>

			<div class="pulseinspector-tab-body">
				<?php
				if ( 'shield' === $active_tab ) {
					$this->render_shield_tab( $env, $settings );
				} elseif ( 'integrity' === $active_tab ) {
					$integrity_renderer = new IntegrityTabRenderer( self::NONCE_ACTION, self::NONCE_FIELD );
					$integrity_renderer->render();
				} elseif ( 'diagnostics' === $active_tab ) {
					$this->render_diagnostics_tab( $env, $rollback );
				} elseif ( 'events' === $active_tab ) {
					$this->render_events_tab();
				} else {
					$health_renderer = new HealthDashboardRenderer( $this->plugin, self::NONCE_ACTION, self::NONCE_FIELD );
					$view_data       = $health_renderer->build_view_data( $env, $rollback, $settings );
					$health_renderer->render( $view_data, $settings );
				}
				?>
			</div>
		</div>
		<?php
	}

	/**
	 * Renders the prominent 10-minute SafeRollback confirmation banner when changes await confirmation.
	 *
	 * @param array<string, mixed> $rollback   SafeRollback state.
	 * @param string               $active_tab Current admin tab slug.
	 * @return void
	 */
	private function render_confirmation_banner( array $rollback, string $active_tab ): void {
		if ( 'pending_confirmation' !== (string) $rollback['status'] ) {
			return;
		}

		$remaining     = max( 0, (int) $rollback['expires_at'] - time() );
		$rem_minutes   = (int) floor( $remaining / 60 );
		$rem_seconds   = (int) ( $remaining % 60 );
		$emergency_url = get_transient( 'pulseinspector_emergency_url_' . get_current_user_id() );
		?>
		<div class="pulseinspector-confirm-banner" role="alert">
			<div class="pulseinspector-confirm-copy">
				<strong><?php esc_html_e( 'SafeRollback 10-Minute Confirmation Active', 'pulseinspector' ); ?></strong>
				<p>
					<?php
					printf(
						/* translators: 1: Remaining minutes, 2: Remaining seconds. */
						esc_html__( 'New .htaccess rules passed the HTTP 200 loopback self-test. Check your site in another tab and confirm within %1$d min %2$02d sec, or PulseInspector will automatically restore your previous .htaccess.', 'pulseinspector' ),
						(int) $rem_minutes,
						(int) $rem_seconds
					);
					?>
				</p>
				<?php if ( is_string( $emergency_url ) && '' !== $emergency_url ) : ?>
					<p class="pulseinspector-meta">
						<?php esc_html_e( 'One-time emergency rollback link:', 'pulseinspector' ); ?>
						<a href="<?php echo esc_url( $emergency_url ); ?>"><?php esc_html_e( 'Trigger Emergency Rollback', 'pulseinspector' ); ?></a>
					</p>
				<?php endif; ?>
			</div>
			<div class="pulseinspector-confirm-actions">
				<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" class="pulseinspector-inline-form">
					<input type="hidden" name="action" value="pulseinspector_confirm_rollback" />
					<input type="hidden" name="pulseinspector_tab" value="<?php echo esc_attr( $active_tab ); ?>" />
					<?php wp_nonce_field( self::NONCE_ACTION, self::NONCE_FIELD ); ?>
					<button type="submit" class="button button-primary">
						<?php esc_html_e( 'Everything works, confirm', 'pulseinspector' ); ?>
					</button>
				</form>

				<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" class="pulseinspector-inline-form">
					<input type="hidden" name="action" value="pulseinspector_manual_rollback" />
					<input type="hidden" name="pulseinspector_tab" value="<?php echo esc_attr( $active_tab ); ?>" />
					<?php wp_nonce_field( self::NONCE_ACTION, self::NONCE_FIELD ); ?>
					<button type="submit" class="button button-secondary">
						<?php esc_html_e( 'Rollback now', 'pulseinspector' ); ?>
					</button>
				</form>
			</div>
		</div>
		<?php
	}

	/**
	 * Renders Tab 1: Shield at the Edge (3 one-click presets, active rule status, Nginx warning, whitelist).
	 *
	 * @param array<string, mixed> $env      Environment report.
	 * @param array<string, mixed> $settings Plugin settings.
	 * @return void
	 */
	private function render_shield_tab( array $env, array $settings ): void {
		$shield_enabled   = Plugin::is_module_enabled( 'shield' );
		$shield           = isset( $settings['shield'] ) && is_array( $settings['shield'] ) ? $settings['shield'] : array();
		$active_preset    = $shield_enabled ? (string) ( $shield['preset'] ?? 'none' ) : 'none';
		$presets          = ShieldModule::get_presets();
		$can_htaccess     = ! empty( $env['htaccess']['writable'] ) && ! empty( $env['web_server']['supports_htaccess'] );
		$nginx_bypass     = ! empty( $env['static_probe']['nginx_bypass'] );
		$verified_ip      = LoginLimiter::get_verified_client_ip();
		?>
		<div class="pulseinspector-card">
			<div class="pulseinspector-card-head">
				<div>
					<h2>
						<?php $this->render_th_label( __( 'One-Click Protection Level', 'pulseinspector' ), __( 'Choose a ready-made protection level. All .htaccess rules are written inside # BEGIN PulseInspector through SafeRollback with an automatic 5-second HTTP 200 self-test and 10-minute confirmation timer.', 'pulseinspector' ) ); ?>
					</h2>
					<div class="pulseinspector-meta">
						<?php esc_html_e( 'Cut bot CPU load before PHP starts while keeping search engines, WooCommerce checkout, and REST API safe.', 'pulseinspector' ); ?>
					</div>
				</div>
				<div>
					<?php if ( $shield_enabled ) : ?>
						<span class="pulseinspector-pill pulseinspector-pill-ok"><?php esc_html_e( 'Shield Active', 'pulseinspector' ); ?></span>
						<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" class="pulseinspector-inline-form">
							<input type="hidden" name="action" value="pulseinspector_disable_shield" />
							<?php wp_nonce_field( self::NONCE_ACTION, self::NONCE_FIELD ); ?>
							<button type="submit" class="button button-secondary button-small">
								<?php esc_html_e( 'Disable Shield', 'pulseinspector' ); ?>
							</button>
						</form>
					<?php else : ?>
						<span class="pulseinspector-pill pulseinspector-pill-neutral"><?php esc_html_e( 'Shield Inactive', 'pulseinspector' ); ?></span>
					<?php endif; ?>
				</div>
			</div>

			<?php if ( ! $can_htaccess ) : ?>
				<div class="pulseinspector-inline-alert pulseinspector-inline-alert-warn">
					<?php esc_html_e( 'Notice: .htaccess is either not writable or your active web server stack does not parse .htaccess. Check the Diagnostics & Environment tab before applying rules.', 'pulseinspector' ); ?>
				</div>
			<?php endif; ?>

			<div class="pulseinspector-preset-grid">
				<?php foreach ( $presets as $preset_key => $preset ) : ?>
					<?php
					$is_active      = ( $active_preset === $preset_key );
					$is_recommended = ( 'optimal' === $preset_key );
					$card_classes   = 'pulseinspector-preset-card';
					if ( $is_active ) {
						$card_classes .= ' pulseinspector-preset-active';
					} elseif ( $is_recommended ) {
						$card_classes .= ' pulseinspector-preset-recommended';
					}
					?>
					<div class="<?php echo esc_attr( $card_classes ); ?>">
						<div class="pulseinspector-preset-top">
							<h3><?php echo esc_html( (string) $preset['title'] ); ?></h3>
							<span class="pulseinspector-pill <?php echo esc_attr( $is_active ? 'pulseinspector-pill-ok' : ( $is_recommended ? 'pulseinspector-pill-info' : 'pulseinspector-pill-neutral' ) ); ?>">
								<?php
								echo esc_html(
									$is_active
										? __( 'Active', 'pulseinspector' )
										: (string) $preset['badge']
								);
								?>
							</span>
						</div>
						<p class="pulseinspector-preset-desc"><?php echo esc_html( (string) $preset['description'] ); ?></p>
						<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
							<input type="hidden" name="action" value="pulseinspector_apply_preset" />
							<input type="hidden" name="pulseinspector_preset" value="<?php echo esc_attr( $preset_key ); ?>" />
							<?php wp_nonce_field( self::NONCE_ACTION, self::NONCE_FIELD ); ?>
							<button
								type="submit"
								class="button <?php echo esc_attr( $is_recommended && ! $is_active ? 'button-primary' : 'button-secondary' ); ?>"
								<?php disabled( empty( $env['htaccess']['writable'] ) ); ?>
							>
								<?php
								echo esc_html(
									$is_active
										? __( 'Reapply Preset', 'pulseinspector' )
										: __( 'Activate Preset', 'pulseinspector' )
								);
								?>
							</button>
						</form>
					</div>
				<?php endforeach; ?>
			</div>
		</div>

		<div class="pulseinspector-grid pulseinspector-section-gap">
			<div class="pulseinspector-card">
				<div class="pulseinspector-card-head">
					<h2><?php esc_html_e( 'Active Edge & PHP Protection Rules', 'pulseinspector' ); ?></h2>
				</div>

				<table class="widefat striped pulseinspector-table">
					<tbody>
						<tr>
							<th>
								<?php $this->render_th_label( __( 'AI Crawlers & SEO Scrapers', 'pulseinspector' ), __( 'Blocks resource-heavy AI training bots and SEO scrapers (GPTBot, ClaudeBot, CCBot, Bytespider, Amazonbot, SemrushBot, AhrefsBot, MJ12bot, DotBot) at .htaccess level before PHP runs. Googlebot, Bingbot, and payment webhooks are never blocked.', 'pulseinspector' ) ); ?>
							</th>
							<td>
								<?php
								$this->render_status_pill(
									$shield_enabled && ! empty( $shield['block_ai_seo_bots'] ) ? 'ok' : 'neutral',
									$shield_enabled && ! empty( $shield['block_ai_seo_bots'] ) ? __( 'Blocked via .htaccess (HTTP 403)', 'pulseinspector' ) : __( 'Off', 'pulseinspector' )
								);
								?>
							</td>
						</tr>
						<tr>
							<th>
								<?php $this->render_th_label( __( 'XML-RPC Protection', 'pulseinspector' ), __( 'xmlrpc.php is a frequent target for brute-force amplification and DDoS pingbacks. Full block returns HTTP 403 before PHP; Soft mode disables pingbacks and system.multicall in PHP.', 'pulseinspector' ) ); ?>
							</th>
							<td>
								<?php
								$xmlrpc = $shield_enabled ? (string) ( $shield['xmlrpc_mode'] ?? 'off' ) : 'off';
								if ( 'block' === $xmlrpc ) {
									$this->render_status_pill( 'ok', __( 'Full Block via .htaccess (HTTP 403)', 'pulseinspector' ) );
								} elseif ( 'soft' === $xmlrpc ) {
									$this->render_status_pill( 'info', __( 'Soft Mode (Pingbacks & multicall disabled)', 'pulseinspector' ) );
								} else {
									$this->render_status_pill( 'neutral', __( 'Off', 'pulseinspector' ) );
								}
								?>
							</td>
						</tr>
						<tr>
							<th>
								<?php
								$search_label = __( 'Search (?s=) & Filter Flood', 'pulseinspector' );
								$search_tip   = __( 'Stops abusive long search queries and excessive filter chains at .htaccess level while explicitly allowing WooCommerce cart, checkout, my-account, and /wp-json/ endpoints.', 'pulseinspector' );
								$parts        = explode( '(?s=)', $search_label, 2 );
								if ( 2 === count( $parts ) ) {
									echo esc_html( $parts[0] );
									echo '<span class="pulseinspector-nowrap">(?s=)</span>';
									$this->render_th_label( $parts[1], $search_tip );
								} else {
									$this->render_th_label( $search_label, $search_tip );
								}
								?>
							</th>
							<td>
								<?php
								$search_on = $shield_enabled && ! empty( $shield['block_search_flood'] );
								$this->render_status_pill(
									$search_on ? 'ok' : 'neutral',
									$search_on ? __( 'Active (WooCommerce & REST safe)', 'pulseinspector' ) : __( 'Off', 'pulseinspector' )
								);
								?>
							</td>
						</tr>
						<tr>
							<th>
								<?php $this->render_th_label( __( 'Uploads PHP Execution Block', 'pulseinspector' ), __( 'Prevents uploaded .php/.phtml/.phar files inside wp-content/uploads/ from executing even if an attacker manages to upload a malicious script.', 'pulseinspector' ) ); ?>
							</th>
							<td>
								<?php
								$uploads_on = $shield_enabled && ! empty( $shield['protect_uploads_php'] );
								$this->render_status_pill(
									$uploads_on ? 'ok' : 'neutral',
									$uploads_on ? __( 'Blocked via .htaccess', 'pulseinspector' ) : __( 'Off', 'pulseinspector' )
								);
								?>
							</td>
						</tr>
						<tr>
							<th>
								<?php $this->render_th_label( __( 'Sensitive & Hidden Files', 'pulseinspector' ), __( 'Blocks direct web access to wp-config.php, hidden dotfiles (.env, .git), readme.html, and license.txt while keeping /.well-known/ open for SSL renewals.', 'pulseinspector' ) ); ?>
							</th>
							<td>
								<?php
								$files_on = $shield_enabled && ! empty( $shield['protect_sensitive_files'] );
								if ( $files_on && $nginx_bypass ) :
									$this->render_status_pill( 'warn', __( 'Partial (Nginx serves static files)', 'pulseinspector' ) );
									?>
									<div class="pulseinspector-rec">
										<?php esc_html_e( 'Active Static Assets Probe detected that Nginx delivers static files (such as readme.html or license.txt) directly bypassing .htaccess. PHP files like wp-config.php remain protected by Apache/PHP, while blocking static files requires Nginx rules in your hosting panel.', 'pulseinspector' ); ?>
									</div>
								<?php elseif ( $files_on ) : ?>
									<?php $this->render_status_pill( 'ok', __( 'Protected via .htaccess', 'pulseinspector' ) ); ?>
								<?php else : ?>
									<?php $this->render_status_pill( 'neutral', __( 'Off', 'pulseinspector' ) ); ?>
								<?php endif; ?>
							</td>
						</tr>
						<tr>
							<th>
								<?php $this->render_th_label( __( 'PHP-Layer Hardening', 'pulseinspector' ), __( 'Applied cleanly via WordPress hooks without modifying wp-config.php: disables the built-in theme/plugin code editor, hides WordPress generator version in HTML/RSS, and blocks ?author=N plus unauthenticated /wp/v2/users enumeration.', 'pulseinspector' ) ); ?>
							</th>
							<td>
								<?php
								$hardening_on = $shield_enabled && ( ! empty( $shield['disable_file_editor'] ) || ! empty( $shield['hide_wp_version'] ) || ! empty( $shield['block_user_enumeration'] ) );
								$this->render_status_pill(
									$hardening_on ? 'ok' : 'neutral',
									$hardening_on ? __( 'Active (File Editor, Version, User Enum)', 'pulseinspector' ) : __( 'Off', 'pulseinspector' )
								);
								?>
							</td>
						</tr>
						<tr>
							<th>
								<?php $this->render_th_label( __( 'Login Rate Limiter', 'pulseinspector' ), __( 'Tracks failed wp-login.php attempts per IP in lightweight WordPress transients using verified REMOTE_ADDR (never blindly trusting spoofable X-Forwarded-For or auto-whitelisting shared reverse-proxy IPs). Successful login clears failed attempt counters automatically.', 'pulseinspector' ) ); ?>
							</th>
							<td>
								<?php if ( $shield_enabled && ! empty( $shield['login_limiter_enabled'] ) ) : ?>
									<?php
									$this->render_status_pill(
										'ok',
										sprintf(
											/* translators: 1: Maximum failed attempts, 2: Lockout duration in minutes. */
											__( 'Active (%1$d attempts / %2$d min)', 'pulseinspector' ),
											(int) ( $shield['login_max_attempts'] ?? 5 ),
											(int) ( $shield['login_lockout_minutes'] ?? 15 )
										)
									);
									?>
									<div class="pulseinspector-meta">
										<?php
										if ( '' !== $verified_ip ) {
											printf(
												/* translators: %s: Verified REMOTE_ADDR of current request. */
												esc_html__( 'Verified REMOTE_ADDR: %s', 'pulseinspector' ),
												esc_html( $verified_ip )
											);
										}
										?>
									</div>
								<?php else : ?>
									<?php $this->render_status_pill( 'neutral', __( 'Off', 'pulseinspector' ) ); ?>
								<?php endif; ?>
							</td>
						</tr>
					</tbody>
				</table>
			</div>

			<div class="pulseinspector-card">
				<div class="pulseinspector-card-head">
					<h2>
						<?php $this->render_th_label( __( 'Bot User-Agent Whitelist', 'pulseinspector' ), __( 'Add any User-Agent fragments that must always be allowed through the AI/SEO bot filter (for example, an SEO tool you personally use). Googlebot, Bingbot, Applebot, DuckDuckBot, and payment webhooks are already protected by default.', 'pulseinspector' ) ); ?>
					</h2>
				</div>

				<p class="pulseinspector-rec">
					<?php esc_html_e( 'Useful search engines (Googlebot, Bingbot, Applebot, DuckDuckBot) and payment webhooks are already protected by default — you do not need to enter them manually. Add only extra User-Agent tokens you want to allow (separated by commas or new lines). Example: AhrefsBot, SemrushBot, UptimeRobot', 'pulseinspector' ); ?>
				</p>

				<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
					<input type="hidden" name="action" value="pulseinspector_save_whitelist" />
					<?php wp_nonce_field( self::NONCE_ACTION, self::NONCE_FIELD ); ?>
					<label for="pulseinspector-bot-whitelist" class="screen-reader-text">
						<?php esc_html_e( 'Allowed User-Agent tokens', 'pulseinspector' ); ?>
					</label>
					<textarea
						id="pulseinspector-bot-whitelist"
						name="pulseinspector_bot_whitelist"
						rows="4"
						class="large-text code"
						placeholder="<?php esc_attr_e( 'Example: UptimeRobot, AhrefsBot', 'pulseinspector' ); ?>"
					><?php echo esc_textarea( (string) ( $shield['bot_whitelist'] ?? '' ) ); ?></textarea>
					<p>
						<button type="submit" class="button button-primary">
							<?php esc_html_e( 'Save Whitelist', 'pulseinspector' ); ?>
						</button>
					</p>
				</form>
			</div>
		</div>
		<?php
	}

	/**
	 * Renders Tab 2: Diagnostics & Environment (Hosting Environment, SafeRollback, Speed Audit, Static Probe).
	 *
	 * @param array<string, mixed> $env      Environment report.
	 * @param array<string, mixed> $rollback SafeRollback state.
	 * @return void
	 */
	private function render_diagnostics_tab( array $env, array $rollback ): void {
		$static     = $env['static_probe'];
		$speed      = $env['speed_audit'];
		$client_ip  = $env['client_ip'];
		$crash_test = isset( $rollback['last_crash_test'] ) && is_array( $rollback['last_crash_test'] )
			? $rollback['last_crash_test']
			: array();
		?>
		<div class="pulseinspector-grid">
			<div class="pulseinspector-card">
				<div class="pulseinspector-card-head">
					<h2><?php esc_html_e( 'Hosting Environment', 'pulseinspector' ); ?></h2>
					<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
						<input type="hidden" name="action" value="pulseinspector_refresh_snapshot" />
						<?php wp_nonce_field( self::NONCE_ACTION, self::NONCE_FIELD ); ?>
						<button type="submit" class="button button-secondary button-small">
							<?php esc_html_e( 'Refresh Snapshot & Probes', 'pulseinspector' ); ?>
						</button>
					</form>
				</div>

				<table class="widefat striped pulseinspector-table">
					<tbody>
						<tr>
							<th>
								<?php $this->render_th_label( __( 'Web Server Stack', 'pulseinspector' ), __( 'Shows which web server handles incoming requests and PHP. Apache and OpenLiteSpeed support .htaccess rules directly; Pure Nginx ignores .htaccess. You can override auto-detection if your host hides headers.', 'pulseinspector' ) ); ?>
							</th>
							<td>
								<strong><?php echo esc_html( (string) $env['web_server']['label'] ); ?></strong>
								<?php if ( ! empty( $env['web_server']['is_overridden'] ) ) : ?>
									<span class="pulseinspector-pill pulseinspector-pill-info"><?php esc_html_e( 'Manual', 'pulseinspector' ); ?></span>
									<div class="pulseinspector-meta">
										<?php
										printf(
											/* translators: %s: Auto-detected web server stack label. */
											esc_html__( 'Auto-detected: %s', 'pulseinspector' ),
											esc_html( (string) $env['web_server']['detected_label'] )
										);
										?>
									</div>
								<?php endif; ?>
								<?php if ( ! empty( $env['web_server']['show_software'] ) ) : ?>
									<div class="pulseinspector-meta"><?php echo esc_html( (string) $env['web_server']['software'] ); ?></div>
								<?php endif; ?>
								<div class="pulseinspector-meta">
									<?php
									echo esc_html(
										! empty( $env['web_server']['supports_htaccess'] )
											? __( '.htaccess supported for pre-PHP Shield rules', 'pulseinspector' )
											: __( '.htaccess not natively parsed by this stack', 'pulseinspector' )
									);
									?>
								</div>
								<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" class="pulseinspector-stack-form">
									<input type="hidden" name="action" value="pulseinspector_save_stack" />
									<?php wp_nonce_field( self::NONCE_ACTION, self::NONCE_FIELD ); ?>
									<label for="pulseinspector-server-stack" class="screen-reader-text">
										<?php esc_html_e( 'Server stack override', 'pulseinspector' ); ?>
									</label>
									<select id="pulseinspector-server-stack" name="pulseinspector_server_stack" class="pulseinspector-select-sm">
										<?php foreach ( Environment::get_stack_options() as $stack_key => $stack_label ) : ?>
											<option
												value="<?php echo esc_attr( $stack_key ); ?>"
												<?php selected( (string) $env['web_server']['override_stack'], $stack_key ); ?>
											>
												<?php echo esc_html( $stack_label ); ?>
											</option>
										<?php endforeach; ?>
									</select>
									<button type="submit" class="button button-secondary button-small">
										<?php esc_html_e( 'Save', 'pulseinspector' ); ?>
									</button>
								</form>
							</td>
						</tr>
						<tr>
							<th>
								<?php $this->render_th_label( __( 'Client Real IP (Proxy)', 'pulseinspector' ), __( 'Checks whether WordPress receives the true visitor IP in REMOTE_ADDR or a proxy IP. Accurate client IP detection is essential so login protection does not accidentally block all visitors behind a reverse proxy.', 'pulseinspector' ) ); ?>
							</th>
							<td>
								<?php
								$ip_status = (string) ( $client_ip['status'] ?? 'cli' );
								$ip_pill   = 'ok' === $ip_status ? 'pulseinspector-pill-ok' : ( 'warn' === $ip_status ? 'pulseinspector-pill-warn' : 'pulseinspector-pill-neutral' );
								?>
								<span class="pulseinspector-pill <?php echo esc_attr( $ip_pill ); ?>">
									<?php
									if ( 'ok' === $ip_status ) {
										esc_html_e( 'Verified', 'pulseinspector' );
									} elseif ( 'warn' === $ip_status ) {
										esc_html_e( 'Review Needed', 'pulseinspector' );
									} else {
										esc_html_e( 'CLI Context', 'pulseinspector' );
									}
									?>
								</span>
								<?php if ( '' !== (string) $client_ip['remote_addr'] ) : ?>
									<code><?php echo esc_html( (string) $client_ip['remote_addr'] ); ?></code>
								<?php endif; ?>
								<div class="pulseinspector-meta"><?php echo esc_html( (string) $client_ip['summary'] ); ?></div>
							</td>
						</tr>
						<tr>
							<th>
								<?php $this->render_th_label( __( 'Cloudflare', 'pulseinspector' ), __( 'Detects whether traffic passes through the Cloudflare CDN/WAF proxy. Good to know when configuring IP headers and caching rules.', 'pulseinspector' ) ); ?>
							</th>
							<td>
								<?php if ( ! empty( $env['cloudflare']['detected'] ) ) : ?>
									<span class="pulseinspector-pill pulseinspector-pill-ok"><?php esc_html_e( 'Detected', 'pulseinspector' ); ?></span>
									<div class="pulseinspector-meta">
										<?php echo esc_html( implode( ', ', (array) $env['cloudflare']['signals'] ) ); ?>
									</div>
								<?php else : ?>
									<span class="pulseinspector-pill pulseinspector-pill-neutral"><?php esc_html_e( 'Not Detected', 'pulseinspector' ); ?></span>
								<?php endif; ?>
							</td>
						</tr>
						<tr>
							<th>
								<?php $this->render_th_label( __( 'WooCommerce', 'pulseinspector' ), __( 'Detects an active WooCommerce store so PulseInspector can tailor memory recommendations and avoid breaking checkout or cart flows.', 'pulseinspector' ) ); ?>
							</th>
							<td>
								<?php if ( ! empty( $env['woocommerce']['active'] ) ) : ?>
									<span class="pulseinspector-pill pulseinspector-pill-ok"><?php esc_html_e( 'Active', 'pulseinspector' ); ?></span>
									<?php if ( '' !== (string) $env['woocommerce']['version'] ) : ?>
										<span class="pulseinspector-meta">
											<?php
											printf(
												/* translators: %s: WooCommerce version string. */
												esc_html__( 'v%s', 'pulseinspector' ),
												esc_html( (string) $env['woocommerce']['version'] )
											);
											?>
										</span>
									<?php endif; ?>
								<?php else : ?>
									<span class="pulseinspector-pill pulseinspector-pill-neutral"><?php esc_html_e( 'Not Active', 'pulseinspector' ); ?></span>
								<?php endif; ?>
							</td>
						</tr>
						<tr>
							<th>
								<?php $this->render_th_label( __( 'PHP & Limits', 'pulseinspector' ), __( 'Your PHP version, handler (LSAPI/PHP-FPM), and memory/time caps. If WP_MEMORY_LIMIT is 40M while PHP allows more, heavy admin tasks or builders may hit memory errors unless raised in wp-config.php.', 'pulseinspector' ) ); ?>
							</th>
							<td>
								<strong><?php echo esc_html( (string) $env['php']['version'] ); ?></strong>
								<span class="pulseinspector-meta">
									<?php
									printf(
										/* translators: %s: Human-friendly PHP handler name (e.g., LSAPI or PHP-FPM). */
										esc_html__( 'PHP Handler: %s', 'pulseinspector' ),
										esc_html( (string) $env['php']['handler_label'] )
									);
									?>
								</span>
								<div class="pulseinspector-meta">
									<?php
									printf(
										/* translators: 1: PHP memory_limit, 2: WP_MEMORY_LIMIT, 3: max_execution_time in seconds. */
										esc_html__( 'PHP RAM: %1$s | WP_MEMORY_LIMIT: %2$s | Max Exec: %3$ds', 'pulseinspector' ),
										esc_html( (string) $env['php']['memory_limit'] ),
										esc_html( '' !== (string) $env['php']['wp_memory_limit'] ? (string) $env['php']['wp_memory_limit'] : 'n/a' ),
										(int) $env['php']['max_execution_time']
									);
									?>
								</div>
								<?php if ( ! empty( $env['php']['wp_memory_low'] ) ) : ?>
									<div class="pulseinspector-meta">
										<span class="pulseinspector-pill pulseinspector-pill-warn">
											<?php esc_html_e( 'Low WP_MEMORY_LIMIT', 'pulseinspector' ); ?>
										</span>
										<?php esc_html_e( 'WordPress defaults to 40M on single-site installs. If you run heavy plugins or WooCommerce, consider defining WP_MEMORY_LIMIT as 128M or 256M in wp-config.php.', 'pulseinspector' ); ?>
									</div>
								<?php endif; ?>
								<div class="pulseinspector-meta">
									<?php
									printf(
										/* translators: 1: upload_max_filesize, 2: post_max_size. */
										esc_html__( 'Upload: %1$s | Post: %2$s', 'pulseinspector' ),
										esc_html( (string) $env['php']['upload_max_filesize'] ),
										esc_html( (string) $env['php']['post_max_size'] )
									);
									?>
								</div>
							</td>
						</tr>
						<tr>
							<th>
								<?php $this->render_th_label( __( 'WordPress & Database', 'pulseinspector' ), __( 'Confirms WordPress core version, MySQL/MariaDB server version, and that all three PulseInspector database tables exist cleanly.', 'pulseinspector' ) ); ?>
							</th>
							<td>
								<?php
								printf(
									/* translators: 1: WordPress version, 2: Database version, 3: PulseInspector schema version. */
									esc_html__( 'WP %1$s | DB %2$s | Schema v%3$s', 'pulseinspector' ),
									esc_html( (string) $env['wordpress']['version'] ),
									esc_html( (string) $env['wordpress']['db_version'] ),
									esc_html( (string) $env['wordpress']['db_schema'] )
								);
								?>
								<div class="pulseinspector-meta">
									<?php
									foreach ( (array) $env['wordpress']['tables'] as $table_info ) {
										$t_name   = isset( $table_info['name'] ) ? (string) $table_info['name'] : '';
										$t_exists = ! empty( $table_info['exists'] );
										?>
										<span class="pulseinspector-pill <?php echo esc_attr( $t_exists ? 'pulseinspector-pill-ok' : 'pulseinspector-pill-err' ); ?>">
											<?php echo esc_html( $t_name ); ?>
										</span>
										<?php
									}
									?>
								</div>
							</td>
						</tr>
						<tr>
							<th>
								<?php $this->render_th_label( __( '.htaccess Status', 'pulseinspector' ), __( 'Checks whether PHP can safely read and write your root .htaccess file. Writable status is required for SafeRollback and pre-PHP bot blocking.', 'pulseinspector' ) ); ?>
							</th>
							<td>
								<?php if ( ! empty( $env['htaccess']['writable'] ) ) : ?>
									<span class="pulseinspector-pill pulseinspector-pill-ok"><?php esc_html_e( 'Writable', 'pulseinspector' ); ?></span>
								<?php else : ?>
									<span class="pulseinspector-pill pulseinspector-pill-err"><?php esc_html_e( 'Not Writable', 'pulseinspector' ); ?></span>
								<?php endif; ?>

								<?php if ( ! empty( $env['htaccess']['has_pulseinspector_block'] ) ) : ?>
									<span class="pulseinspector-pill pulseinspector-pill-info"><?php esc_html_e( 'PulseInspector Block Present', 'pulseinspector' ); ?></span>
								<?php else : ?>
									<span class="pulseinspector-pill pulseinspector-pill-neutral"><?php esc_html_e( 'No PulseInspector Block', 'pulseinspector' ); ?></span>
								<?php endif; ?>

								<?php if ( '' !== (string) $env['htaccess']['sha256'] ) : ?>
									<div class="pulseinspector-meta">
										<code class="pulseinspector-hash"><?php echo esc_html( (string) $env['htaccess']['sha256'] ); ?></code>
									</div>
								<?php endif; ?>
							</td>
						</tr>
					</tbody>
				</table>
			</div>

			<div class="pulseinspector-card">
				<div class="pulseinspector-card-head">
					<h2><?php esc_html_e( 'SafeRollback Engine', 'pulseinspector' ); ?></h2>
				</div>

				<table class="widefat striped pulseinspector-table">
					<tbody>
						<tr>
							<th>
								<?php $this->render_th_label( __( 'Engine Status', 'pulseinspector' ), __( 'Reflects the live operational state of .htaccess rule writes (separate from planned crash-test runs). Ready means the engine is healthy and waiting for changes.', 'pulseinspector' ) ); ?>
							</th>
							<td>
								<?php
								$rb_status = (string) $rollback['status'];
								$rb_pill   = 'ok';
								$rb_label  = __( 'Ready (Idle)', 'pulseinspector' );

								if ( 'pending_confirmation' === $rb_status ) {
									$rb_pill  = 'warn';
									$rb_label = __( 'Pending Confirmation', 'pulseinspector' );
								} elseif ( 'confirmed' === $rb_status ) {
									$rb_pill  = 'ok';
									$rb_label = __( 'Confirmed & Active', 'pulseinspector' );
								} elseif ( 'rolled_back' === $rb_status ) {
									$rb_pill  = 'warn';
									$rb_label = __( 'Rolled Back', 'pulseinspector' );
								} elseif ( 'error' === $rb_status ) {
									$rb_pill  = 'err';
									$rb_label = __( 'Error', 'pulseinspector' );
								}
								$this->render_status_pill( $rb_pill, $rb_label );
								?>
							</td>
						</tr>
						<tr>
							<th>
								<?php $this->render_th_label( __( 'Last Crash Test', 'pulseinspector' ), __( 'Outcome of the most recent planned SafeRollback crash test. Passing proves that an invalid .htaccess directive is caught and auto-reverted to the exact SHA-256.', 'pulseinspector' ) ); ?>
							</th>
							<td>
								<?php
								$ct_status = isset( $crash_test['status'] ) ? (string) $crash_test['status'] : '';
								if ( 'passed' === $ct_status ) :
									$this->render_status_pill( 'ok', __( 'Passed', 'pulseinspector' ) );
									?>
									<div class="pulseinspector-meta">
										<?php
										printf(
											/* translators: 1: HTTP status caught (e.g. 500), 2: Local timestamp of test. */
											esc_html__( 'Caught HTTP %1$d & SHA-256 verified (%2$s)', 'pulseinspector' ),
											(int) ( $crash_test['http_status'] ?? 500 ),
											esc_html( wp_date( 'Y-m-d H:i:s', (int) ( $crash_test['tested_at'] ?? time() ) ) )
										);
										?>
									</div>
								<?php elseif ( 'failed' === $ct_status ) : ?>
									<?php $this->render_status_pill( 'warn', __( 'Not Triggered / Failed', 'pulseinspector' ) ); ?>
									<div class="pulseinspector-meta">
										<?php
										printf(
											/* translators: 1: HTTP status received, 2: Local timestamp of test. */
											esc_html__( 'HTTP %1$d received (%2$s)', 'pulseinspector' ),
											(int) ( $crash_test['http_status'] ?? 0 ),
											esc_html( wp_date( 'Y-m-d H:i:s', (int) ( $crash_test['tested_at'] ?? time() ) ) )
										);
										?>
									</div>
								<?php else : ?>
									<span class="pulseinspector-meta"><?php esc_html_e( 'Not run yet', 'pulseinspector' ); ?></span>
								<?php endif; ?>
							</td>
						</tr>
						<tr>
							<th>
								<?php $this->render_th_label( __( 'Last Rule Loopback HTTP', 'pulseinspector' ), __( 'HTTP status code returned by the 5-second loopback self-test during the most recent real rule application.', 'pulseinspector' ) ); ?>
							</th>
							<td>
								<?php
								$last_http = (int) $rollback['last_http_status'];
								echo esc_html( $last_http > 0 ? (string) $last_http : __( 'No rules applied yet', 'pulseinspector' ) );
								?>
							</td>
						</tr>
						<tr>
							<th>
								<?php $this->render_th_label( __( 'Backup SHA-256', 'pulseinspector' ), __( 'Cryptographic SHA-256 fingerprint of your .htaccess captured right before the last SafeRollback write. Used to verify byte-for-byte restoration.', 'pulseinspector' ) ); ?>
							</th>
							<td>
								<?php if ( '' !== (string) $rollback['backup_sha256'] ) : ?>
									<code class="pulseinspector-hash"><?php echo esc_html( (string) $rollback['backup_sha256'] ); ?></code>
								<?php else : ?>
									<span class="pulseinspector-meta"><?php esc_html_e( 'None yet', 'pulseinspector' ); ?></span>
								<?php endif; ?>
							</td>
						</tr>
						<tr>
							<th>
								<?php $this->render_th_label( __( 'Current .htaccess SHA-256', 'pulseinspector' ), __( 'Live SHA-256 checksum of .htaccess on disk. Matching the Backup SHA-256 confirms an exact restoration.', 'pulseinspector' ) ); ?>
							</th>
							<td>
								<?php if ( '' !== (string) $env['htaccess']['sha256'] ) : ?>
									<code class="pulseinspector-hash"><?php echo esc_html( (string) $env['htaccess']['sha256'] ); ?></code>
								<?php else : ?>
									<span class="pulseinspector-meta"><?php esc_html_e( 'Unavailable', 'pulseinspector' ); ?></span>
								<?php endif; ?>
							</td>
						</tr>
					</tbody>
				</table>

				<div class="pulseinspector-crash-box">
					<h3><?php esc_html_e( 'Controlled SafeRollback Crash Test', 'pulseinspector' ); ?></h3>
					<p>
						<?php esc_html_e( 'Backs up .htaccess with SHA-256, writes an intentionally invalid directive inside # BEGIN PulseInspector using flock(), runs a 5-second loopback self-test, expects HTTP 500, and automatically restores the exact original .htaccess.', 'pulseinspector' ); ?>
					</p>
					<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
						<input type="hidden" name="action" value="pulseinspector_crash_test" />
						<?php wp_nonce_field( self::NONCE_ACTION, self::NONCE_FIELD ); ?>
						<button
							type="submit"
							class="button button-primary"
							<?php disabled( empty( $env['htaccess']['writable'] ) ); ?>
						>
							<?php esc_html_e( 'Run Controlled Crash Test', 'pulseinspector' ); ?>
						</button>
					</form>
				</div>
			</div>
		</div>

		<div class="pulseinspector-grid">
			<div class="pulseinspector-card">
				<div class="pulseinspector-card-head">
					<h2><?php esc_html_e( 'Server Speed & Acceleration Audit', 'pulseinspector' ); ?></h2>
				</div>

				<table class="widefat striped pulseinspector-table">
					<tbody>
						<tr>
							<th>
								<?php $this->render_th_label( __( 'PHP OPcache', 'pulseinspector' ), __( 'Caches compiled PHP bytecode in RAM so WordPress does not re-parse PHP files on every visit. Healthy OPcache has plenty of free memory (<85% used), free script slots (<85%), and 0 OOM restarts.', 'pulseinspector' ) ); ?>
							</th>
							<td>
								<?php
								$op = $speed['opcache'];
								$this->render_status_pill( (string) $op['status'], (string) $op['label'] );
								?>
								<?php if ( ! empty( $op['enabled'] ) && ! empty( $op['metrics'] ) && empty( $op['restricted'] ) ) : ?>
									<?php $m = $op['metrics']; ?>
									<div class="pulseinspector-meta">
										<?php
										printf(
											/* translators: 1: OPcache hit rate percentage, 2: Used MB, 3: Total MB, 4: Memory usage percentage. */
											esc_html__( 'Hit Rate: %1$s%% | Memory: %2$s / %3$s MB (%4$s%%)', 'pulseinspector' ),
											esc_html( number_format_i18n( (float) $m['hit_rate'], 1 ) ),
											esc_html( number_format_i18n( (float) $m['used_mb'], 1 ) ),
											esc_html( number_format_i18n( (float) $m['total_mb'], 1 ) ),
											esc_html( number_format_i18n( (float) $m['mem_used_pct'], 1 ) )
										);
										?>
									</div>
									<div class="pulseinspector-meta">
										<?php
										printf(
											/* translators: 1: Cached scripts count, 2: Max cached keys, 3: Slot usage percentage, 4: OOM restarts count. */
											esc_html__( 'Slots: %1$s / %2$s (%3$s%%) | OOM Restarts: %4$d', 'pulseinspector' ),
											esc_html( number_format_i18n( (int) $m['cached_scripts'] ) ),
											esc_html( number_format_i18n( (int) $m['max_keys'] ) ),
											esc_html( number_format_i18n( (float) $m['keys_used_pct'], 1 ) ),
											(int) $m['oom_restarts']
										);
										?>
									</div>
								<?php elseif ( ! empty( $op['enabled'] ) && ! empty( $op['restricted'] ) && ! empty( $op['metrics'] ) ) : ?>
									<div class="pulseinspector-meta">
										<?php
										printf(
											/* translators: 1: Configured OPcache memory MB, 2: Configured max_accelerated_files. */
											esc_html__( 'php.ini Limit: %1$d MB | Max Accelerated Files: %2$s', 'pulseinspector' ),
											(int) $op['metrics']['total_mb'],
											esc_html( number_format_i18n( (int) $op['metrics']['max_keys'] ) )
										);
										?>
									</div>
								<?php endif; ?>
								<div class="pulseinspector-rec"><?php echo esc_html( (string) $op['recommendation'] ); ?></div>
							</td>
						</tr>
						<tr>
							<th>
								<?php $this->render_th_label( __( 'Persistent Object Cache', 'pulseinspector' ), __( 'Stores repeated WordPress database query results in fast RAM (Redis or Memcached). Especially helpful for WooCommerce, logged-in users, and busy wp-admin screens.', 'pulseinspector' ) ); ?>
							</th>
							<td>
								<?php
								$oc = $speed['object_cache'];
								$this->render_status_pill( (string) $oc['status'], (string) $oc['label'] );
								?>
								<?php if ( ! empty( $oc['available'] ) ) : ?>
									<div class="pulseinspector-meta">
										<?php
										printf(
											/* translators: %s: List of available PHP extensions. */
											esc_html__( 'Server extensions available: %s', 'pulseinspector' ),
											esc_html( implode( ', ', (array) $oc['available'] ) )
										);
										?>
									</div>
								<?php endif; ?>
								<div class="pulseinspector-rec"><?php echo esc_html( (string) $oc['recommendation'] ); ?></div>
							</td>
						</tr>
						<tr>
							<th>
								<?php $this->render_th_label( __( 'Page Cache', 'pulseinspector' ), __( 'Serves pre-built HTML pages directly to visitors without booting PHP or querying MySQL. Checked via homepage loopback response headers.', 'pulseinspector' ) ); ?>
							</th>
							<td>
								<?php
								$pc = $speed['page_cache'];
								$this->render_status_pill( (string) $pc['status'], (string) $pc['label'] );
								?>
								<?php if ( ! empty( $pc['signals'] ) ) : ?>
									<div class="pulseinspector-meta"><?php echo esc_html( implode( ' | ', (array) $pc['signals'] ) ); ?></div>
								<?php endif; ?>
								<div class="pulseinspector-rec"><?php echo esc_html( (string) $pc['recommendation'] ); ?></div>
							</td>
						</tr>
						<tr>
							<th>
								<?php $this->render_th_label( __( 'Database Engine', 'pulseinspector' ), __( 'InnoDB uses row-level locking and crash recovery, keeping sites fast under concurrent visitors. Legacy MyISAM locks whole tables on every write and should be converted to InnoDB.', 'pulseinspector' ) ); ?>
							</th>
							<td>
								<?php
								$db = $speed['db_engines'];
								$this->render_status_pill( (string) $db['status'], (string) $db['label'] );
								?>
								<?php if ( ! empty( $db['myisam_tables'] ) ) : ?>
									<div class="pulseinspector-meta">
										<?php
										printf(
											/* translators: %s: Comma-separated list of MyISAM table names. */
											esc_html__( 'MyISAM tables: %s', 'pulseinspector' ),
											esc_html( implode( ', ', (array) $db['myisam_tables'] ) )
										);
										?>
									</div>
								<?php endif; ?>
								<div class="pulseinspector-rec"><?php echo esc_html( (string) $db['recommendation'] ); ?></div>
							</td>
						</tr>
						<tr>
							<th>
								<?php $this->render_th_label( __( 'WP-Cron Mode', 'pulseinspector' ), __( 'Controls how WordPress runs scheduled tasks (backups, updates, emails). Default WP-Cron fires during visitor requests; System Cron (DISABLE_WP_CRON = true) moves this to a background server schedule.', 'pulseinspector' ) ); ?>
							</th>
							<td>
								<?php
								$cron = $speed['wp_cron'];
								$this->render_status_pill( (string) $cron['status'], (string) $cron['label'] );
								?>
								<div class="pulseinspector-rec"><?php echo esc_html( (string) $cron['recommendation'] ); ?></div>
							</td>
						</tr>
					</tbody>
				</table>
			</div>

			<div class="pulseinspector-card">
				<div class="pulseinspector-card-head">
					<h2><?php esc_html_e( 'Active Static Assets Probe', 'pulseinspector' ); ?></h2>
					<?php if ( ! empty( $static['checked_at'] ) ) : ?>
						<span class="pulseinspector-meta">
							<?php
							printf(
								/* translators: %s: Local formatted timestamp of the last static probe. */
								esc_html__( 'Last tested: %s', 'pulseinspector' ),
								esc_html( wp_date( 'Y-m-d H:i:s', (int) $static['checked_at'] ) )
							);
							?>
						</span>
					<?php endif; ?>
				</div>

				<table class="widefat striped pulseinspector-table">
					<tbody>
						<tr>
							<th>
								<?php $this->render_th_label( __( 'Static Delivery (Nginx Bypass)', 'pulseinspector' ), __( 'Checks whether a front-end Nginx proxy serves CSS, images, and text files directly without passing them to Apache/.htaccess. Good for speed, and important because .htaccess static-file rules may be skipped by Nginx.', 'pulseinspector' ) ); ?>
							</th>
							<td>
								<?php if ( ! empty( $static['nginx_bypass'] ) ) : ?>
									<span class="pulseinspector-pill pulseinspector-pill-info"><?php esc_html_e( 'Nginx Serves Static Directly', 'pulseinspector' ); ?></span>
									<div class="pulseinspector-rec">
										<?php esc_html_e( 'Static files are delivered by Nginx bypassing .htaccess (faster static delivery; configure browser cache/compression in hosting Nginx settings if needed).', 'pulseinspector' ); ?>
									</div>
								<?php else : ?>
									<span class="pulseinspector-pill pulseinspector-pill-ok"><?php esc_html_e( 'Served by Main Web Server', 'pulseinspector' ); ?></span>
									<div class="pulseinspector-rec">
										<?php esc_html_e( 'Static assets pass through your primary web server stack.', 'pulseinspector' ); ?>
									</div>
								<?php endif; ?>
								<?php if ( ! empty( $static['servers'] ) ) : ?>
									<div class="pulseinspector-meta">
										<?php
										printf(
											/* translators: %s: Observed HTTP Server header(s) on static assets. */
											esc_html__( 'Static Server header: %s', 'pulseinspector' ),
											esc_html( implode( ', ', (array) $static['servers'] ) )
										);
										?>
									</div>
								<?php endif; ?>
							</td>
						</tr>
						<tr>
							<th>
								<?php $this->render_th_label( __( 'Text Compression', 'pulseinspector' ), __( 'Compresses CSS, JS, and text files using Brotli or Gzip before sending them to browsers, shrinking transfer sizes by 60-80%.', 'pulseinspector' ) ); ?>
							</th>
							<td>
								<?php
								$this->render_status_pill(
									! empty( $static['compression_ok'] ) ? 'ok' : 'warn',
									(string) $static['compression']
								);
								?>
								<div class="pulseinspector-rec">
									<?php
									echo esc_html(
										! empty( $static['compression_ok'] )
											? __( 'Text static assets are compressed in transit for faster page loads.', 'pulseinspector' )
											: __( 'Neither Brotli nor Gzip Content-Encoding was returned on CSS/TXT probes. Enable Gzip or Brotli compression in your hosting panel.', 'pulseinspector' )
									);
									?>
								</div>
							</td>
						</tr>
						<tr>
							<th>
								<?php $this->render_th_label( __( 'Browser Caching', 'pulseinspector' ), __( 'Cache-Control / Expires headers tell visitors\' browsers to reuse static assets locally instead of re-downloading them on every page view.', 'pulseinspector' ) ); ?>
							</th>
							<td>
								<?php if ( ! empty( $static['browser_cache_ok'] ) ) : ?>
									<span class="pulseinspector-pill pulseinspector-pill-ok"><?php esc_html_e( 'Active', 'pulseinspector' ); ?></span>
									<?php if ( (int) $static['browser_cache_age'] > 0 ) : ?>
										<span class="pulseinspector-meta">
											<?php
											printf(
												/* translators: %s: Cache-Control max-age formatted in seconds or days. */
												esc_html__( 'max-age: %s', 'pulseinspector' ),
												esc_html( $this->format_duration( (int) $static['browser_cache_age'] ) )
											);
											?>
										</span>
									<?php endif; ?>
								<?php else : ?>
									<span class="pulseinspector-pill pulseinspector-pill-warn"><?php echo esc_html_x( 'Not Detected', 'browser caching', 'pulseinspector' ); ?></span>
									<div class="pulseinspector-rec">
										<?php esc_html_e( 'No Cache-Control max-age or Expires header was detected on tested static files. Enabling browser caching reduces repeat requests.', 'pulseinspector' ); ?>
									</div>
								<?php endif; ?>
							</td>
						</tr>
						<tr>
							<th>
								<?php $this->render_th_label( __( 'HTTP Protocol', 'pulseinspector' ), __( 'Modern HTTP/2 and HTTP/3 (QUIC) protocols multiplex assets over a single connection, noticeably speeding up WordPress pages with many scripts and images.', 'pulseinspector' ) ); ?>
							</th>
							<td>
								<?php
								$this->render_status_pill(
									! empty( $static['protocol_modern'] ) ? 'ok' : 'info',
									(string) $static['protocol']
								);
								?>
							</td>
						</tr>
						<tr>
							<th><?php esc_html_e( 'Probed Files', 'pulseinspector' ); ?></th>
							<td>
								<?php foreach ( (array) $static['files'] as $file_probe ) : ?>
									<?php
									if ( ! is_array( $file_probe ) ) {
										continue;
									}
									$f_ok   = ! empty( $file_probe['ok'] );
									$f_enc  = '' !== (string) ( $file_probe['content_encoding'] ?? '' ) ? (string) $file_probe['content_encoding'] : 'none';
									$f_code = (int) ( $file_probe['http_status'] ?? 0 );
									?>
									<div class="pulseinspector-probe-row">
										<span class="pulseinspector-pill <?php echo esc_attr( $f_ok ? 'pulseinspector-pill-ok' : 'pulseinspector-pill-err' ); ?>">
											<?php echo esc_html( $f_code > 0 ? (string) $f_code : 'ERR' ); ?>
										</span>
										<strong><?php echo esc_html( (string) ( $file_probe['label'] ?? '' ) ); ?></strong>
										<span class="pulseinspector-meta">
											<?php
											printf(
												/* translators: 1: Content-Encoding value, 2: Server header value. */
												esc_html__( 'enc: %1$s | server: %2$s', 'pulseinspector' ),
												esc_html( $f_enc ),
												esc_html( '' !== (string) ( $file_probe['server'] ?? '' ) ? (string) $file_probe['server'] : 'n/a' )
											);
											?>
										</span>
									</div>
								<?php endforeach; ?>
							</td>
						</tr>
					</tbody>
				</table>
			</div>
		</div>
		<?php
	}

	/**
	 * Renders Tab 3: Core Event Log.
	 *
	 * @return void
	 */
	private function render_events_tab(): void {
		$logger   = $this->plugin->get_logger();
		$events   = $logger->get_recent( 50 );
		$count    = $logger->get_count();
		$tz_label = $this->get_timezone_label();
		?>
		<div class="pulseinspector-card">
			<div class="pulseinspector-card-head">
				<h2>
					<?php
					printf(
						/* translators: 1: Current event count, 2: Maximum event count, 3: Retention window in days. */
						esc_html__( 'Core Event Log (%1$d / %2$d rows, %3$d-day retention)', 'pulseinspector' ),
						(int) $count,
						(int) Logger::MAX_ROWS,
						(int) Logger::RETENTION_DAYS
					);
					?>
				</h2>
				<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
					<input type="hidden" name="action" value="pulseinspector_prune_logs" />
					<?php wp_nonce_field( self::NONCE_ACTION, self::NONCE_FIELD ); ?>
					<button type="submit" class="button button-secondary button-small">
						<?php esc_html_e( 'Run Rotation Now', 'pulseinspector' ); ?>
					</button>
				</form>
			</div>

			<?php if ( empty( $events ) ) : ?>
				<p class="pulseinspector-meta"><?php esc_html_e( 'No events recorded yet.', 'pulseinspector' ); ?></p>
			<?php else : ?>
				<div class="pulseinspector-table-scroll">
					<table class="widefat striped pulseinspector-events-table">
						<thead>
							<tr>
								<th class="pulseinspector-col-time">
									<?php
									printf(
										/* translators: %s: WordPress site timezone label. */
										esc_html__( 'Time (%s)', 'pulseinspector' ),
										esc_html( $tz_label )
									);
									?>
								</th>
								<th class="pulseinspector-col-severity"><?php esc_html_e( 'Severity', 'pulseinspector' ); ?></th>
								<th class="pulseinspector-col-module"><?php esc_html_e( 'Module', 'pulseinspector' ); ?></th>
								<th class="pulseinspector-col-code"><?php esc_html_e( 'Code', 'pulseinspector' ); ?></th>
								<th class="pulseinspector-col-message"><?php esc_html_e( 'Message', 'pulseinspector' ); ?></th>
							</tr>
						</thead>
						<tbody>
							<?php foreach ( $events as $event ) : ?>
								<?php
								$sev        = isset( $event['severity'] ) ? (string) $event['severity'] : 'info';
								$mod        = isset( $event['module'] ) ? (string) $event['module'] : 'core';
								$created_at = isset( $event['created_at'] ) ? (string) $event['created_at'] : '';
								$local_time = $this->format_utc_to_local( $created_at );
								$msg        = Logger::format_event_message( $event );
								?>
								<tr>
									<td class="pulseinspector-col-time"><code><?php echo esc_html( $local_time ); ?></code></td>
									<td class="pulseinspector-col-severity">
										<span class="pulseinspector-pill pulseinspector-sev-<?php echo esc_attr( sanitize_html_class( $sev ) ); ?>">
											<?php echo esc_html( Logger::format_severity_label( $sev ) ); ?>
										</span>
									</td>
									<td class="pulseinspector-col-module"><?php echo esc_html( Logger::format_module_label( $mod ) ); ?></td>
									<td class="pulseinspector-col-code"><code><?php echo esc_html( (string) ( $event['event_code'] ?? '' ) ); ?></code></td>
									<td class="pulseinspector-col-message"><?php echo esc_html( $msg ); ?></td>
								</tr>
							<?php endforeach; ?>
						</tbody>
					</table>
				</div>
			<?php endif; ?>
		</div>
		<?php
	}

	/**
	 * Renders a label with a pure-CSS ? tooltip glued to the last word so the icon never wraps onto its own line.
	 *
	 * @param string $label   Heading or table header text.
	 * @param string $tooltip Plain-language explanation text.
	 * @return void
	 */
	private function render_th_label( string $label, string $tooltip = '' ): void {
		if ( '' === $tooltip ) {
			echo esc_html( $label );
			return;
		}

		$last_space = strrpos( $label, ' ' );
		if ( false !== $last_space ) {
			echo esc_html( substr( $label, 0, $last_space + 1 ) );
			$tail = substr( $label, $last_space + 1 );
		} else {
			$tail = $label;
		}
		?><span class="pulseinspector-nowrap"><?php echo esc_html( $tail ); ?><span class="pulseinspector-tip" tabindex="0" aria-label="<?php echo esc_attr( $tooltip ); ?>"><span class="pulseinspector-tip-icon" aria-hidden="true">?</span><span class="pulseinspector-tip-bubble" role="tooltip"><?php echo esc_html( $tooltip ); ?></span></span></span><?php
	}

	/**
	 * Renders a colored status pill badge.
	 *
	 * @param string $status One of: ok, warn, err, info, neutral.
	 * @param string $label  Badge text.
	 * @return void
	 */
	private function render_status_pill( string $status, string $label ): void {
		$map = array(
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
	 * Resolves the active allowlisted admin tab from query parameters.
	 *
	 * @return string
	 */
	private function get_current_tab(): string {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only admin tab selection validated against strict allowlist.
		$tab = isset( $_GET['tab'] ) && is_string( $_GET['tab'] )
			// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only admin tab selection validated against strict allowlist.
			? sanitize_key( wp_unslash( $_GET['tab'] ) )
			: 'health';

		return in_array( $tab, self::ALLOWED_TABS, true ) ? $tab : 'health';
	}

	/**
	 * Reads an allowlisted return tab from a nonce-verified POST request.
	 *
	 * @param string $fallback Default tab slug.
	 * @return string
	 */
	private function get_posted_tab( string $fallback = 'health' ): string {
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Called strictly after check_admin_referer().
		$tab = isset( $_POST['pulseinspector_tab'] ) && is_string( $_POST['pulseinspector_tab'] )
			// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Called strictly after check_admin_referer().
			? sanitize_key( wp_unslash( $_POST['pulseinspector_tab'] ) )
			: $fallback;

		return in_array( $tab, self::ALLOWED_TABS, true ) ? $tab : $fallback;
	}

	/**
	 * Formats a stored UTC datetime string into the WordPress site local timezone via wp_date().
	 *
	 * @param string $utc_datetime UTC datetime string (Y-m-d H:i:s).
	 * @return string
	 */
	private function format_utc_to_local( string $utc_datetime ): string {
		if ( '' === $utc_datetime ) {
			return '';
		}

		$timestamp = strtotime( $utc_datetime . ' UTC' );
		if ( false === $timestamp ) {
			return $utc_datetime;
		}

		$formatted = wp_date( 'Y-m-d H:i:s', $timestamp );

		return is_string( $formatted ) ? $formatted : $utc_datetime;
	}

	/**
	 * Returns a compact site timezone label for the event log header.
	 *
	 * @return string
	 */
	private function get_timezone_label(): string {
		$tz = wp_timezone_string();
		if ( is_string( $tz ) && '' !== $tz ) {
			return $tz;
		}

		return __( 'Local', 'pulseinspector' );
	}

	/**
	 * Formats a cache max-age duration in seconds into a readable duration string.
	 *
	 * @param int $seconds Duration in seconds.
	 * @return string
	 */
	private function format_duration( int $seconds ): string {
		if ( $seconds >= DAY_IN_SECONDS ) {
			$days = (int) round( $seconds / DAY_IN_SECONDS );
			return sprintf(
				/* translators: %d: Number of days. */
				__( '%d days', 'pulseinspector' ),
				$days
			);
		}

		if ( $seconds >= HOUR_IN_SECONDS ) {
			$hours = (int) round( $seconds / HOUR_IN_SECONDS );
			return sprintf(
				/* translators: %d: Number of hours. */
				__( '%d hours', 'pulseinspector' ),
				$hours
			);
		}

		return sprintf(
			/* translators: %d: Number of seconds. */
			__( '%d sec', 'pulseinspector' ),
			$seconds
		);
	}

	/**
	 * Computes the traffic-light health indicator for the header.
	 *
	 * @param array<string, mixed> $env      Environment report.
	 * @param array<string, mixed> $rollback SafeRollback state.
	 * @return array<string, string>
	 */
	private function compute_health_status( array $env, array $rollback ): array {
		$status           = isset( $rollback['status'] ) ? (string) $rollback['status'] : 'idle';
		$integrity_report = IntegrityModule::get_cached_report();
		$integrity_state  = is_array( $integrity_report ) ? (string) ( $integrity_report['overall_status'] ?? 'ok' ) : 'ok';

		if ( 'error' === $status || empty( $env['htaccess']['path_valid'] ) || 'err' === $integrity_state ) {
			return array(
				'level' => 'red',
				'label' => __( 'Action Required', 'pulseinspector' ),
			);
		}

		if ( 'pending_confirmation' === $status || empty( $env['htaccess']['writable'] ) || 'warn' === $integrity_state ) {
			return array(
				'level' => 'yellow',
				'label' => __( 'Attention Needed', 'pulseinspector' ),
			);
		}

		return array(
			'level' => 'green',
			'label' => __( 'Core Healthy', 'pulseinspector' ),
		);
	}

	/**
	 * Strictly enforces manage_options capability and CSRF nonce verification on admin POST handlers.
	 *
	 * @return void
	 */
	private function authorize_action(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die(
				esc_html__( 'You do not have permission to perform this action.', 'pulseinspector' ),
				esc_html__( 'Forbidden', 'pulseinspector' ),
				array( 'response' => 403 )
			);
		}

		check_admin_referer( self::NONCE_ACTION, self::NONCE_FIELD );
	}

	/**
	 * Stores a short-lived admin notice for the current user.
	 *
	 * @param string $type    Notice type (success, warning, error, info).
	 * @param string $message Plain text notice message.
	 * @return void
	 */
	private function set_notice( string $type, string $message ): void {
		$allowed = array( 'success', 'warning', 'error', 'info' );
		$safe    = in_array( $type, $allowed, true ) ? $type : 'info';

		set_transient(
			'pulseinspector_admin_notice_' . get_current_user_id(),
			array(
				'type'    => $safe,
				'message' => sanitize_text_field( $message ),
			),
			60
		);
	}

	/**
	 * Retrieves and deletes the current user's flash notice if present.
	 *
	 * @return array<string, string>|null
	 */
	private function pop_notice(): ?array {
		$key    = 'pulseinspector_admin_notice_' . get_current_user_id();
		$notice = get_transient( $key );

		if ( ! is_array( $notice ) || empty( $notice['message'] ) ) {
			return null;
		}

		delete_transient( $key );

		return array(
			'type'    => isset( $notice['type'] ) ? sanitize_key( (string) $notice['type'] ) : 'info',
			'message' => (string) $notice['message'],
		);
	}

	/**
	 * Redirects back to the selected PulseInspector admin tab safely.
	 *
	 * @param string $tab Allowlisted tab slug.
	 * @return void
	 */
	private function redirect_back( string $tab = 'shield' ): void {
		$safe_tab = in_array( $tab, self::ALLOWED_TABS, true ) ? $tab : 'shield';

		wp_safe_redirect(
			add_query_arg(
				array(
					'page' => self::MENU_SLUG,
					'tab'  => $safe_tab,
				),
				admin_url( 'admin.php' )
			)
		);
		exit;
	}
}
