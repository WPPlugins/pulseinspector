<?php
/**
 * PHP-layer WordPress Hardening without modifying wp-config.php.
 *
 * @package PulseInspector\Modules\Shield
 */

namespace PulseInspector\Modules\Shield;

defined( 'ABSPATH' ) || exit;

/**
 * Class Hardening
 */
final class Hardening {

	/**
	 * Shield module settings.
	 *
	 * @var array<string, mixed>
	 */
	private array $config;

	/**
	 * Constructor.
	 *
	 * @param array<string, mixed> $config Shield module configuration.
	 */
	public function __construct( array $config ) {
		$this->config = $config;
	}

	/**
	 * Registers enabled PHP-layer hardening hooks.
	 *
	 * @return void
	 */
	public function register_hooks(): void {
		if ( ! empty( $this->config['disable_file_editor'] ) ) {
			add_filter( 'map_meta_cap', array( $this, 'disable_file_editor_caps' ), 10, 2 );
		}

		if ( ! empty( $this->config['hide_wp_version'] ) ) {
			remove_action( 'wp_head', 'wp_generator' );
			add_filter( 'the_generator', '__return_empty_string' );
		}

		if ( ! empty( $this->config['block_user_enumeration'] ) ) {
			add_action( 'template_redirect', array( $this, 'block_author_query_enumeration' ), 1 );
			add_filter( 'rest_pre_dispatch', array( $this, 'restrict_rest_users_endpoint' ), 10, 3 );
		}

		if ( isset( $this->config['xmlrpc_mode'] ) && 'soft' === $this->config['xmlrpc_mode'] ) {
			add_filter( 'xmlrpc_methods', array( $this, 'disable_dangerous_xmlrpc_methods' ) );
			add_filter( 'wp_headers', array( $this, 'strip_pingback_header' ) );
		}
	}

	/**
	 * Disables the built-in theme and plugin code editor via capability mapping (no wp-config.php edit).
	 *
	 * @param array<int, string> $caps Mapped primitive capabilities.
	 * @param string             $cap  Requested capability name.
	 * @return array<int, string>
	 */
	public function disable_file_editor_caps( array $caps, string $cap ): array {
		if ( in_array( $cap, array( 'edit_themes', 'edit_plugins', 'edit_files' ), true ) ) {
			return array( 'do_not_allow' );
		}

		return $caps;
	}

	/**
	 * Redirects unauthenticated frontend ?author=N enumeration queries to the homepage.
	 *
	 * @return void
	 */
	public function block_author_query_enumeration(): void {
		if ( is_admin() || is_user_logged_in() ) {
			return;
		}

		$author_id = absint( get_query_var( 'author', 0 ) );
		if ( $author_id <= 0 ) {
			return;
		}

		$query_string = isset( $_SERVER['QUERY_STRING'] ) && is_string( $_SERVER['QUERY_STRING'] )
			? sanitize_text_field( wp_unslash( $_SERVER['QUERY_STRING'] ) )
			: '';

		if ( 1 === preg_match( '/(^|&)author=\d+/i', $query_string ) ) {
			do_action( 'pulseinspector_request_blocked' );
			wp_safe_redirect( home_url( '/' ), 301 );
			exit;
		}
	}

	/**
	 * Restricts /wp/v2/users REST API routes for guests and low-privilege roles (e.g., subscriber)
	 * while preserving access for roles with list_users or edit_posts (wp-admin & Block Editor).
	 *
	 * @param mixed            $result  Pre-dispatch result.
	 * @param \WP_REST_Server  $server  REST server instance.
	 * @param \WP_REST_Request $request Current REST request.
	 * @return mixed
	 */
	public function restrict_rest_users_endpoint( $result, $server, $request ) {
		if ( current_user_can( 'list_users' ) || current_user_can( 'edit_posts' ) ) {
			return $result;
		}

		if ( ! is_object( $request ) || ! method_exists( $request, 'get_route' ) ) {
			return $result;
		}

		$route = (string) $request->get_route();
		if ( 1 === preg_match( '#^/wp/v2/users(?:/|$)#i', $route ) ) {
			do_action( 'pulseinspector_request_blocked' );
			return new \WP_Error(
				'pulseinspector_rest_users_restricted',
				__( 'User enumeration via REST API is restricted for unauthenticated visitors.', 'pulseinspector' ),
				array( 'status' => 403 )
			);
		}

		return $result;
	}

	/**
	 * Removes pingback and system.multicall methods in Soft XML-RPC mode.
	 *
	 * @param array<string, mixed> $methods Registered XML-RPC methods.
	 * @return array<string, mixed>
	 */
	public function disable_dangerous_xmlrpc_methods( array $methods ): array {
		unset(
			$methods['pingback.ping'],
			$methods['pingback.extensions.getPingbacks'],
			$methods['system.multicall']
		);

		return $methods;
	}

	/**
	 * Removes the X-Pingback HTTP header in Soft XML-RPC mode.
	 *
	 * @param array<string, string> $headers HTTP response headers.
	 * @return array<string, string>
	 */
	public function strip_pingback_header( array $headers ): array {
		unset( $headers['X-Pingback'] );

		return $headers;
	}
}
