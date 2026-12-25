<?php
/**
 * Lightweight transient-based wp-login.php brute-force limiter using verified REMOTE_ADDR.
 *
 * @package PulseInspector\Modules\Shield
 */

namespace PulseInspector\Modules\Shield;

use PulseInspector\Core\Logger;

defined( 'ABSPATH' ) || exit;

/**
 * Class LoginLimiter
 */
final class LoginLimiter {

	/**
	 * Shield module configuration.
	 *
	 * @var array<string, mixed>
	 */
	private array $config;

	/**
	 * Core event logger.
	 *
	 * @var Logger
	 */
	private Logger $logger;

	/**
	 * Constructor.
	 *
	 * @param array<string, mixed> $config Shield module configuration.
	 * @param Logger               $logger Core event logger instance.
	 */
	public function __construct( array $config, Logger $logger ) {
		$this->config = $config;
		$this->logger = $logger;
	}

	/**
	 * Registers login protection hooks when login_limiter_enabled is true.
	 *
	 * @return void
	 */
	public function register_hooks(): void {
		if ( empty( $this->config['login_limiter_enabled'] ) ) {
			return;
		}

		add_filter( 'authenticate', array( $this, 'check_lockout' ), 5, 3 );
		add_action( 'wp_login_failed', array( $this, 'record_failed_attempt' ), 10, 1 );
		add_action( 'wp_login', array( $this, 'handle_successful_login' ), 10, 2 );
	}

	/**
	 * Returns the verified client IP strictly from REMOTE_ADDR (never trusts spoofable X-Forwarded-For).
	 *
	 * @return string Validated IP address or empty string.
	 */
	public static function get_verified_client_ip(): string {
		if ( ! isset( $_SERVER['REMOTE_ADDR'] ) || ! is_string( $_SERVER['REMOTE_ADDR'] ) ) {
			return '';
		}

		$raw = trim( sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) );

		return ( false !== filter_var( $raw, FILTER_VALIDATE_IP ) ) ? $raw : '';
	}

	/**
	 * Checks whether the current request has a direct public client IP (not private/loopback and no proxy headers).
	 * Prevents shared reverse-proxy IPs from ever bypassing login brute-force protection for all visitors.
	 *
	 * @param string $ip Validated REMOTE_ADDR value.
	 * @return bool
	 */
	public static function is_direct_public_client_ip( string $ip ): bool {
		if ( '' === $ip ) {
			return false;
		}

		// Never treat private, loopback, or reserved IPs as uniquely identifying a single visitor.
		if ( false === filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE ) ) {
			return false;
		}

		// If reverse-proxy headers are present, REMOTE_ADDR may be a shared proxy/CDN IP.
		$proxy_headers = array(
			'HTTP_X_FORWARDED_FOR',
			'HTTP_X_REAL_IP',
			'HTTP_CF_CONNECTING_IP',
			'HTTP_FORWARDED',
		);

		foreach ( $proxy_headers as $header ) {
			if ( isset( $_SERVER[ $header ] ) && is_string( $_SERVER[ $header ] ) && '' !== trim( sanitize_text_field( wp_unslash( $_SERVER[ $header ] ) ) ) ) {
				return false;
			}
		}

		return true;
	}

	/**
	 * Blocks login attempts from temporarily locked IP addresses.
	 *
	 * @param \WP_User|\WP_Error|null $user     Authenticated user or error.
	 * @param string                  $username Attempted username.
	 * @param string                  $password Attempted password.
	 * @return \WP_User|\WP_Error|null
	 */
	public function check_lockout( $user, string $username, string $password ) {
		if ( '' === $username && '' === $password ) {
			return $user;
		}

		$ip = self::get_verified_client_ip();
		if ( '' === $ip || $this->is_whitelisted( $ip ) ) {
			return $user;
		}

		$locked_until = get_transient( $this->lock_key( $ip ) );
		if ( false !== $locked_until ) {
			do_action( 'pulseinspector_request_blocked' );

			// Short-circuit WordPress password verification (priority 20) to save DB + bcrypt CPU on locked IPs.
			remove_filter( 'authenticate', 'wp_authenticate_username_password', 20 );
			remove_filter( 'authenticate', 'wp_authenticate_email_password', 20 );
			remove_filter( 'authenticate', 'wp_authenticate_application_password', 20 );

			$remaining_sec = max( 60, (int) $locked_until - time() );
			$remaining_min = (int) ceil( $remaining_sec / MINUTE_IN_SECONDS );

			return new \WP_Error(
				'pulseinspector_login_locked',
				sprintf(
					/* translators: %d: Remaining lockout time in minutes. */
					__( 'Too many failed login attempts from your IP address. Please try again in %d minute(s).', 'pulseinspector' ),
					$remaining_min
				)
			);
		}

		return $user;
	}

	/**
	 * Records a failed login attempt in a short-lived transient and triggers temporary lockout on threshold.
	 * Exits early if the IP is already locked to avoid redundant transient writes and duplicate log events.
	 *
	 * @param string $username Attempted username.
	 * @return void
	 */
	public function record_failed_attempt( string $username ): void {
		$ip = self::get_verified_client_ip();
		if ( '' === $ip || $this->is_whitelisted( $ip ) ) {
			return;
		}

		if ( false !== get_transient( $this->lock_key( $ip ) ) ) {
			return;
		}

		$max_attempts = max( 3, min( 20, (int) ( $this->config['login_max_attempts'] ?? 5 ) ) );
		$lockout_min  = max( 5, min( 120, (int) ( $this->config['login_lockout_minutes'] ?? 15 ) ) );
		$window_sec   = $lockout_min * MINUTE_IN_SECONDS;

		$count_key = $this->count_key( $ip );
		$attempts  = (int) get_transient( $count_key );
		++$attempts;

		set_transient( $count_key, $attempts, $window_sec );

		if ( $attempts >= $max_attempts ) {
			$expires_at = time() + $window_sec;
			set_transient( $this->lock_key( $ip ), $expires_at, $window_sec );
			delete_transient( $count_key );

			$this->logger->log(
				'warning',
				'shield',
				'login_ip_locked',
				sprintf(
					'Temporarily locked IP after %d failed login attempts (%d min).',
					$attempts,
					$lockout_min
				),
				array(
					'ip_hash'      => substr( hash( 'sha256', $ip ), 0, 16 ),
					'attempts'     => $attempts,
					'lockout_min'  => $lockout_min,
					'username_len' => strlen( sanitize_user( $username ) ),
				)
			);
		}
	}

	/**
	 * Clears failed login counters on successful authentication without blindly whitelisting REMOTE_ADDR.
	 *
	 * @param string   $user_login Authenticated username.
	 * @param \WP_User $user       Authenticated user object.
	 * @return void
	 */
	public function handle_successful_login( string $user_login, $user ): void {
		$ip = self::get_verified_client_ip();
		if ( '' === $ip ) {
			return;
		}

		delete_transient( $this->count_key( $ip ) );
		delete_transient( $this->lock_key( $ip ) );
	}

	/**
	 * Checks whether the given IP is explicitly whitelisted AND proven not to be a shared reverse-proxy or private IP.
	 *
	 * @param string $ip Validated IP address.
	 * @return bool
	 */
	private function is_whitelisted( string $ip ): bool {
		if ( ! self::is_direct_public_client_ip( $ip ) ) {
			return false;
		}

		$ips = isset( $this->config['admin_whitelist_ips'] ) && is_array( $this->config['admin_whitelist_ips'] )
			? $this->config['admin_whitelist_ips']
			: array();

		return in_array( $ip, $ips, true );
	}

	/**
	 * Builds the transient key for failed login counts for an IP.
	 *
	 * @param string $ip Validated IP address.
	 * @return string
	 */
	private function count_key( string $ip ): string {
		return 'pulseinspector_ll_' . substr( hash( 'sha256', $ip ), 0, 20 );
	}

	/**
	 * Builds the transient key for active login lockouts for an IP.
	 *
	 * @param string $ip Validated IP address.
	 * @return string
	 */
	private function lock_key( string $ip ): string {
		return 'pulseinspector_ll_lock_' . substr( hash( 'sha256', $ip ), 0, 20 );
	}
}
