<?php
/**
 * Internal REST API endpoints for the PulseInspector Health Dashboard (namespace: pulseinspector/v1).
 * Every route strictly enforces current_user_can('manage_options') and X-WP-Nonce verification.
 *
 * @package PulseInspector\Admin
 */

namespace PulseInspector\Admin;

use PulseInspector\Core\Plugin;
use PulseInspector\Modules\Integrity\CriticalFilesWatcher;
use PulseInspector\Modules\Integrity\IntegrityModule;
use PulseInspector\Modules\Radar\BackgroundAudit;
use PulseInspector\Modules\Radar\MetricsRepository;
use PulseInspector\Modules\Radar\PluginProfiler;
use PulseInspector\Modules\Radar\TrafficCollector;

defined( 'ABSPATH' ) || exit;

/**
 * Class RestController
 */
final class RestController {

	/**
	 * REST API namespace.
	 *
	 * @var string
	 */
	public const REST_NAMESPACE = 'pulseinspector/v1';

	/**
	 * Core plugin container instance.
	 *
	 * @var Plugin
	 */
	private Plugin $plugin;

	/**
	 * Constructor.
	 *
	 * @param Plugin $plugin Core plugin container.
	 */
	public function __construct( Plugin $plugin ) {
		$this->plugin = $plugin;
	}

	/**
	 * Registers internal PulseInspector REST API routes.
	 *
	 * @return void
	 */
	public function register_routes(): void {
		register_rest_route(
			self::REST_NAMESPACE,
			'/metrics',
			array(
				'methods'             => \WP_REST_Server::READABLE,
				'callback'            => array( $this, 'handle_get_metrics' ),
				'permission_callback' => array( $this, 'check_admin_permission' ),
				'args'                => array(
					'range' => array(
						'default'           => '24h',
						'sanitize_callback' => array( $this, 'sanitize_range' ),
						'validate_callback' => array( $this, 'validate_range' ),
					),
				),
			)
		);

		register_rest_route(
			self::REST_NAMESPACE,
			'/audit/refresh',
			array(
				'methods'             => \WP_REST_Server::CREATABLE,
				'callback'            => array( $this, 'handle_refresh_audit' ),
				'permission_callback' => array( $this, 'check_admin_permission' ),
			)
		);

		register_rest_route(
			self::REST_NAMESPACE,
			'/benchmark',
			array(
				'methods'             => \WP_REST_Server::CREATABLE,
				'callback'            => array( $this, 'handle_run_benchmark' ),
				'permission_callback' => array( $this, 'check_admin_permission' ),
			)
		);

		register_rest_route(
			self::REST_NAMESPACE,
			'/integrity/status',
			array(
				'methods'             => \WP_REST_Server::READABLE,
				'callback'            => array( $this, 'handle_integrity_status' ),
				'permission_callback' => array( $this, 'check_admin_permission' ),
			)
		);

		register_rest_route(
			self::REST_NAMESPACE,
			'/integrity/scan',
			array(
				'methods'             => \WP_REST_Server::CREATABLE,
				'callback'            => array( $this, 'handle_integrity_scan' ),
				'permission_callback' => array( $this, 'check_admin_permission' ),
			)
		);

		register_rest_route(
			self::REST_NAMESPACE,
			'/integrity/baseline',
			array(
				'methods'             => \WP_REST_Server::CREATABLE,
				'callback'            => array( $this, 'handle_integrity_baseline' ),
				'permission_callback' => array( $this, 'check_admin_permission' ),
				'args'                => array(
					'target' => array(
						'default'           => 'files',
						'sanitize_callback' => array( $this, 'sanitize_baseline_target' ),
						'validate_callback' => array( $this, 'validate_baseline_target' ),
					),
					'file'   => array(
						'default'           => '',
						'sanitize_callback' => array( $this, 'sanitize_critical_file' ),
						'validate_callback' => array( $this, 'validate_critical_file' ),
					),
				),
			)
		);
	}

	/**
	 * Enforces administrator capability and explicit X-WP-Nonce verification on all PulseInspector routes.
	 *
	 * @param \WP_REST_Request $request Incoming REST request.
	 * @return bool|\WP_Error
	 */
	public function check_admin_permission( \WP_REST_Request $request ) {
		if ( ! is_user_logged_in() ) {
			return new \WP_Error(
				'pulseinspector_rest_unauthorized',
				__( 'Authentication required.', 'pulseinspector' ),
				array( 'status' => 401 )
			);
		}

		if ( ! current_user_can( 'manage_options' ) ) {
			return new \WP_Error(
				'pulseinspector_rest_forbidden',
				__( 'You do not have permission to access PulseInspector endpoints.', 'pulseinspector' ),
				array( 'status' => 403 )
			);
		}

		$nonce = $request->get_header( 'X-WP-Nonce' );
		if ( ! is_string( $nonce ) || '' === $nonce || ! wp_verify_nonce( sanitize_text_field( $nonce ), 'wp_rest' ) ) {
			return new \WP_Error(
				'pulseinspector_rest_invalid_nonce',
				__( 'Missing or invalid security nonce.', 'pulseinspector' ),
				array( 'status' => 403 )
			);
		}

		return true;
	}

	/**
	 * Validates the chart range query parameter.
	 *
	 * @param mixed $value Raw parameter value.
	 * @return bool
	 */
	public function validate_range( $value ): bool {
		return is_string( $value ) && in_array( $value, array( '24h', '7d' ), true );
	}

	/**
	 * Sanitizes the chart range query parameter.
	 *
	 * @param mixed $value Raw parameter value.
	 * @return string
	 */
	public function sanitize_range( $value ): string {
		$clean = is_string( $value ) ? sanitize_key( $value ) : '24h';

		return ( '7d' === $clean ) ? '7d' : '24h';
	}

	/**
	 * GET /pulseinspector/v1/metrics — returns hourly (24h) or daily (7d) aggregated Radar metrics.
	 *
	 * @param \WP_REST_Request $request REST request.
	 * @return \WP_REST_Response
	 */
	public function handle_get_metrics( \WP_REST_Request $request ): \WP_REST_Response {
		$range = $this->sanitize_range( $request->get_param( 'range' ) );
		$repo  = new MetricsRepository();

		if ( Plugin::is_module_enabled( 'radar' ) ) {
			$collector = new TrafficCollector( $repo );
			$collector->flush_buffer();
		}

		$series = $repo->get_series( $range );

		return new \WP_REST_Response( $series, 200 );
	}

	/**
	 * POST /pulseinspector/v1/audit/refresh — refreshes Bucket 3 & 4 background/DB audit snapshot.
	 *
	 * @param \WP_REST_Request $request REST request.
	 * @return \WP_REST_Response
	 */
	public function handle_refresh_audit( \WP_REST_Request $request ): \WP_REST_Response {
		unset( $request );

		$repo  = new MetricsRepository();
		$audit = new BackgroundAudit( $this->plugin->get_logger(), $repo );
		$data  = $audit->run( true );

		return new \WP_REST_Response(
			array(
				'success' => true,
				'audit'   => $data,
			),
			200
		);
	}

	/**
	 * POST /pulseinspector/v1/benchmark — runs isolated active plugin & theme diagnostic benchmark.
	 *
	 * @param \WP_REST_Request $request REST request.
	 * @return \WP_REST_Response
	 */
	public function handle_run_benchmark( \WP_REST_Request $request ): \WP_REST_Response {
		unset( $request );

		$profiler = new PluginProfiler( $this->plugin->get_logger() );
		$result   = $profiler->run();

		return new \WP_REST_Response(
			array(
				'success'   => true,
				'benchmark' => $result,
			),
			200
		);
	}

	/**
	 * Validates the integrity baseline target argument.
	 *
	 * @param mixed $value Raw parameter value.
	 * @return bool
	 */
	public function validate_baseline_target( $value ): bool {
		return is_string( $value ) && in_array( $value, array( 'files', 'admins', 'all' ), true );
	}

	/**
	 * Sanitizes the integrity baseline target argument.
	 *
	 * @param mixed $value Raw parameter value.
	 * @return string
	 */
	public function sanitize_baseline_target( $value ): string {
		$clean = is_string( $value ) ? sanitize_key( $value ) : 'files';
		return in_array( $clean, array( 'files', 'admins', 'all' ), true ) ? $clean : 'files';
	}

	/**
	 * Validates an optional critical file key against the strict allowlist.
	 *
	 * @param mixed $value Raw parameter value.
	 * @return bool
	 */
	public function validate_critical_file( $value ): bool {
		if ( null === $value || '' === $value ) {
			return true;
		}
		return is_string( $value ) && in_array( $value, CriticalFilesWatcher::MONITORED_FILES, true );
	}

	/**
	 * Sanitizes an optional critical file key against the strict allowlist.
	 *
	 * @param mixed $value Raw parameter value.
	 * @return string
	 */
	public function sanitize_critical_file( $value ): string {
		if ( ! is_string( $value ) || '' === $value ) {
			return '';
		}
		return in_array( $value, CriticalFilesWatcher::MONITORED_FILES, true ) ? $value : '';
	}

	/**
	 * GET /pulseinspector/v1/integrity/status — returns Integrity Watchdog module status and last scan snapshot.
	 *
	 * @param \WP_REST_Request $request REST request.
	 * @return \WP_REST_Response
	 */
	public function handle_integrity_status( \WP_REST_Request $request ): \WP_REST_Response {
		unset( $request );

		$next_cron = wp_next_scheduled( IntegrityModule::CRON_HOOK );

		return new \WP_REST_Response(
			array(
				'enabled'        => Plugin::is_module_enabled( 'integrity' ),
				'next_scheduled' => is_int( $next_cron ) ? $next_cron : 0,
				'report'         => IntegrityModule::get_cached_report(),
			),
			200
		);
	}

	/**
	 * POST /pulseinspector/v1/integrity/scan — executes a full 5-block Integrity Watchdog scan immediately.
	 *
	 * @param \WP_REST_Request $request REST request.
	 * @return \WP_REST_Response
	 */
	public function handle_integrity_scan( \WP_REST_Request $request ): \WP_REST_Response {
		unset( $request );

		$report = IntegrityModule::run_full_scan( $this->plugin, true, true );

		return new \WP_REST_Response(
			array(
				'success' => true,
				'report'  => $report,
			),
			200
		);
	}

	/**
	 * POST /pulseinspector/v1/integrity/baseline — accepts critical file hash(es) and/or approves current admins.
	 *
	 * @param \WP_REST_Request $request REST request.
	 * @return \WP_REST_Response
	 */
	public function handle_integrity_baseline( \WP_REST_Request $request ): \WP_REST_Response {
		$target = $this->sanitize_baseline_target( $request->get_param( 'target' ) );
		$file   = $this->sanitize_critical_file( $request->get_param( 'file' ) );

		$updated_files   = array();
		$approved_admins = array();
		$report          = IntegrityModule::get_cached_report();

		if ( 'files' === $target || 'all' === $target ) {
			$file_res      = IntegrityModule::accept_file_baseline( $this->plugin, '' !== $file ? $file : null );
			$updated_files = $file_res['updated'];
			$report        = $file_res['report'];
		}

		if ( 'admins' === $target || 'all' === $target ) {
			$admin_res       = IntegrityModule::approve_admins_baseline( $this->plugin );
			$approved_admins = $admin_res['approved'];
			$report          = $admin_res['report'];
		}

		return new \WP_REST_Response(
			array(
				'success'         => true,
				'target'          => $target,
				'updated_files'   => $updated_files,
				'approved_admins' => $approved_admins,
				'report'          => $report,
			),
			200
		);
	}
}
