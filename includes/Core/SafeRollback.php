<?php
/**
 * SafeRollback engine for atomic, self-tested .htaccess modifications with automatic rollback.
 *
 * @package PulseInspector\Core
 */

namespace PulseInspector\Core;

defined( 'ABSPATH' ) || exit;

/**
 * Class SafeRollback
 */
final class SafeRollback {

	/**
	 * Opening marker for the isolated PulseInspector .htaccess block.
	 *
	 * @var string
	 */
	public const MARKER_START = '# BEGIN PulseInspector';

	/**
	 * Closing marker for the isolated PulseInspector .htaccess block.
	 *
	 * @var string
	 */
	public const MARKER_END = '# END PulseInspector';

	/**
	 * WP-Cron hook for automatic rollback when confirmation timer expires.
	 *
	 * @var string
	 */
	public const CRON_HOOK = 'pulseinspector_rollback_timeout';

	/**
	 * Confirmation window duration in seconds (10 minutes).
	 *
	 * @var int
	 */
	public const CONFIRM_WINDOW_SECONDS = 600;

	/**
	 * Loopback HTTP self-test timeout in seconds.
	 *
	 * @var int
	 */
	public const LOOPBACK_TIMEOUT = 5;

	/**
	 * Query parameter name for one-time emergency rollback token.
	 *
	 * @var string
	 */
	public const EMERGENCY_QUERY_VAR = 'pulseinspector_emergency_rollback';

	/**
	 * Nonce action for emergency rollback requests.
	 *
	 * @var string
	 */
	public const EMERGENCY_NONCE_ACTION = 'pulseinspector_emergency_rollback_action';

	/**
	 * Logger instance.
	 *
	 * @var Logger
	 */
	private Logger $logger;

	/**
	 * Constructor.
	 *
	 * @param Logger $logger Core event logger instance.
	 */
	public function __construct( Logger $logger ) {
		$this->logger = $logger;
	}

	/**
	 * Registers cron and runtime hooks for timeout rollback and emergency token handling.
	 *
	 * @return void
	 */
	public function register_hooks(): void {
		add_action( self::CRON_HOOK, array( $this, 'handle_timeout_rollback' ) );
		add_action( 'init', array( $this, 'maybe_rollback_expired' ), 5 );
		add_action( 'admin_init', array( $this, 'handle_emergency_token_request' ), 5 );
	}

	/**
	 * Resolves and validates the WordPress home directory via get_home_path() (with ABSPATH as last-resort fallback).
	 * Supports split-directory WordPress installations cleanly.
	 *
	 * @return string|null Realpath of the site home directory without trailing slash, or null on failure.
	 */
	public static function get_validated_home_dir(): ?string {
		if ( ! function_exists( 'get_home_path' ) ) {
			$file_php = ABSPATH . 'wp-admin/includes/file.php';
			if ( is_file( $file_php ) ) {
				require_once $file_php;
			}
		}

		$home_path = function_exists( 'get_home_path' ) ? get_home_path() : '';
		if ( ! is_string( $home_path ) || '' === trim( $home_path ) ) {
			$home_path = ABSPATH;
		}

		$real_home = realpath( $home_path );
		if ( false === $real_home || ! is_dir( $real_home ) ) {
			return null;
		}

		return rtrim( $real_home, '/\\' );
	}

	/**
	 * Validates and returns the root .htaccess path strictly inside the WordPress home directory (get_home_path()).
	 * Rejects symlinks and any path resolving outside the validated home directory.
	 *
	 * @return string|null Validated absolute path or null on failure.
	 */
	public static function get_validated_htaccess_path(): ?string {
		$real_home = self::get_validated_home_dir();
		if ( null === $real_home ) {
			return null;
		}

		$base_dir = $real_home . DIRECTORY_SEPARATOR;
		$target   = $base_dir . '.htaccess';

		if ( is_link( $target ) ) {
			return null;
		}

		if ( file_exists( $target ) ) {
			$real_target = realpath( $target );
			if (
				false === $real_target ||
				0 !== strpos( $real_target, $base_dir ) ||
				dirname( $real_target ) !== $real_home ||
				'.htaccess' !== basename( $real_target )
			) {
				return null;
			}

			return $real_target;
		}

		$parent = realpath( dirname( $target ) );
		if ( false === $parent || $parent !== $real_home ) {
			return null;
		}

		return $target;
	}

	/**
	 * Reads .htaccess content under a shared flock().
	 *
	 * @param string $path Validated .htaccess path.
	 * @return string|null File content, empty string if absent, or null on I/O failure.
	 */
	public static function read_htaccess_locked( string $path ): ?string {
		$validated = self::get_validated_htaccess_path();
		if ( null === $validated || $validated !== $path ) {
			return null;
		}

		if ( ! file_exists( $path ) ) {
			return '';
		}

		if ( ! is_readable( $path ) ) {
			return null;
		}

		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Shared flock() requires native file stream.
		$handle = fopen( $path, 'rb' );
		if ( false === $handle ) {
			return null;
		}

		$content = null;
		if ( flock( $handle, LOCK_SH ) ) {
			$raw     = stream_get_contents( $handle );
			$content = is_string( $raw ) ? $raw : null;
			flock( $handle, LOCK_UN );
		}

		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Closing locked file stream.
		fclose( $handle );

		return $content;
	}

	/**
	 * Writes .htaccess content atomically under an exclusive flock() and verifies SHA-256 integrity.
	 *
	 * @param string $path    Validated .htaccess path.
	 * @param string $content Full content to write.
	 * @return bool True when written and SHA-256 verified.
	 */
	public static function write_htaccess_locked( string $path, string $content ): bool {
		$validated = self::get_validated_htaccess_path();
		if ( null === $validated || $validated !== $path ) {
			return false;
		}

		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Exclusive flock() requires native file stream.
		$handle = fopen( $path, 'c+b' );
		if ( false === $handle ) {
			return false;
		}

		if ( ! flock( $handle, LOCK_EX ) ) {
			// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Closing stream after lock failure.
			fclose( $handle );
			return false;
		}

		rewind( $handle );
		$previous = stream_get_contents( $handle );
		$previous = is_string( $previous ) ? $previous : '';

		$write_ok = self::write_all_bytes( $handle, $content );
		$verified = false;

		if ( $write_ok ) {
			// Verify written bytes via SHA-256 while STILL holding LOCK_EX.
			rewind( $handle );
			$written_content = stream_get_contents( $handle );
			$verified        = is_string( $written_content ) && hash_equals( hash( 'sha256', $content ), hash( 'sha256', $written_content ) );
		}

		if ( ! $verified ) {
			// Restore previous bytes immediately under the same exclusive lock.
			self::write_all_bytes( $handle, $previous );
			flock( $handle, LOCK_UN );
			// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Closing stream after write rollback.
			fclose( $handle );
			clearstatcache( true, $path );
			return false;
		}

		flock( $handle, LOCK_UN );
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Closing locked stream after flush and SHA-256 verification.
		fclose( $handle );
		clearstatcache( true, $path );

		return true;
	}

	/**
	 * Replaces or prepends the isolated # BEGIN PulseInspector ... # END PulseInspector block.
	 *
	 * @param string             $original Original .htaccess content.
	 * @param array<int, string> $lines    Sanitized rule lines to place inside the block.
	 * @return string Updated .htaccess content.
	 */
	public static function build_htaccess_content( string $original, array $lines ): string {
		$eol     = ( false !== strpos( $original, "\r\n" ) ) ? "\r\n" : "\n";
		$cleaned = self::strip_marker_block( $original );

		$sanitized_lines = array();
		foreach ( $lines as $line ) {
			if ( ! is_string( $line ) ) {
				continue;
			}

			$clean_line = str_replace( array( "\r", "\n", "\0" ), '', $line );
			$trimmed    = trim( $clean_line );

			// Prevent marker injection inside user/module lines.
			if ( 0 === strpos( $trimmed, self::MARKER_START ) || 0 === strpos( $trimmed, self::MARKER_END ) ) {
				continue;
			}

			$sanitized_lines[] = $clean_line;
		}

		if ( empty( $sanitized_lines ) ) {
			return $cleaned;
		}

		$block_lines = array_merge(
			array(
				self::MARKER_START,
				'# Managed automatically by PulseInspector SafeRollback. Do not edit manually.',
			),
			$sanitized_lines,
			array(
				self::MARKER_END,
			)
		);

		$block = implode( $eol, $block_lines ) . $eol;

		if ( '' === trim( $cleaned ) ) {
			return $block;
		}

		return $block . $eol . ltrim( $cleaned, "\r\n" );
	}

	/**
	 * Strips the # BEGIN PulseInspector ... # END PulseInspector block from content without altering other rules.
	 *
	 * @param string $content Raw .htaccess content.
	 * @return string Content with the PulseInspector block removed.
	 */
	public static function strip_marker_block( string $content ): string {
		if ( false === strpos( $content, self::MARKER_START ) ) {
			return $content;
		}

		$stripped = preg_replace(
			'/^[ \t]*# BEGIN PulseInspector\b.*?^[ \t]*# END PulseInspector[ \t]*\r?\n?/ms',
			'',
			$content
		);

		if ( ! is_string( $stripped ) ) {
			return $content;
		}

		return ltrim( $stripped, "\r\n" );
	}

	/**
	 * Applies rules inside the # BEGIN PulseInspector block with full SafeRollback protection:
	 * 1. Full backup + SHA-256 persisted before writing.
	 * 2. Exclusive flock() write inside # BEGIN PulseInspector.
	 * 3. Immediate HTTP loopback self-test (5s timeout).
	 * 4. Instant automatic rollback on any HTTP status != 200.
	 * 5. 10-minute confirmation timer + one-time emergency rollback token on HTTP 200.
	 *
	 * @param array<int, string> $lines         Directive lines to place inside the PulseInspector block.
	 * @param bool               $is_crash_test Internal flag when invoked by run_crash_test().
	 * @return array<string, mixed> Detailed execution result.
	 */
	public function apply_rules( array $lines, bool $is_crash_test = false ): array {
		$path = self::get_validated_htaccess_path();
		if ( null === $path ) {
			$this->logger->log( 'error', 'rollback', 'invalid_htaccess_path', 'Refused to access .htaccess outside ABSPATH or via symlink.' );

			return array(
				'success'     => false,
				'rolled_back' => false,
				'http_status' => 0,
				'error'       => __( 'Invalid .htaccess path: must reside directly inside ABSPATH and must not be a symlink.', 'pulseinspector' ),
			);
		}

		$tx_lock = $this->acquire_transaction_lock( $path );
		if ( null === $tx_lock ) {
			return array(
				'success'     => false,
				'rolled_back' => false,
				'locked'      => true,
				'http_status' => 0,
				'error'       => __( 'Another .htaccess modification is already in progress. Please try again in a few seconds.', 'pulseinspector' ),
			);
		}

		try {
			return $this->apply_rules_under_lock( $path, $lines, $is_crash_test );
		} finally {
			$this->release_transaction_lock( $tx_lock );
		}
	}

	/**
	 * Executes the full backup -> write -> loopback -> rollback/save_state cycle while holding the transactional mutex.
	 *
	 * @param string             $path          Validated .htaccess path.
	 * @param array<int, string> $lines         Directive lines.
	 * @param bool               $is_crash_test Internal flag for run_crash_test().
	 * @return array<string, mixed>
	 */
	private function apply_rules_under_lock( string $path, array $lines, bool $is_crash_test ): array {
		$existed = file_exists( $path );
		if ( $existed ) {
			// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_is_writable -- Verifying .htaccess write access before backup.
			$can_write = is_readable( $path ) && is_writable( $path );
		} else {
			// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_is_writable -- Verifying ABSPATH write access to create .htaccess.
			$can_write = is_writable( dirname( $path ) );
		}

		if ( ! $can_write ) {
			$this->logger->log( 'error', 'rollback', 'htaccess_not_writable', 'Target .htaccess file is not writable.' );

			return array(
				'success'     => false,
				'rolled_back' => false,
				'http_status' => 0,
				'error'       => __( 'The .htaccess file is not writable by PHP.', 'pulseinspector' ),
			);
		}

		$current_content = self::read_htaccess_locked( $path );
		if ( ! is_string( $current_content ) ) {
			$this->logger->log( 'error', 'rollback', 'htaccess_read_failed', 'Failed to read .htaccess before applying rules.' );

			return array(
				'success'     => false,
				'rolled_back' => false,
				'http_status' => 0,
				'error'       => __( 'Failed to read existing .htaccess content.', 'pulseinspector' ),
			);
		}

		// Preserve original known-good backup if already in pending_confirmation state.
		$existing_state  = $this->get_state();
		$last_crash_test = isset( $existing_state['last_crash_test'] ) && is_array( $existing_state['last_crash_test'] )
			? $existing_state['last_crash_test']
			: Activator::get_default_rollback_state()['last_crash_test'];

		// Never overwrite a clean confirmed backup with unconfirmed .htaccess content.
		if (
			! $is_crash_test &&
			in_array( (string) $existing_state['status'], array( 'pending_confirmation', 'applying' ), true ) &&
			'' !== $existing_state['backup_sha256']
		) {
			$backup_content = (string) $existing_state['backup_content'];
			$backup_sha256  = (string) $existing_state['backup_sha256'];
			$backup_existed = isset( $existing_state['backup_existed'] ) ? (bool) $existing_state['backup_existed'] : true;
		} else {
			$backup_content = $current_content;
			$backup_sha256  = hash( 'sha256', $backup_content );
			$backup_existed = $existed;
		}

		$new_content = self::build_htaccess_content( $backup_content, $lines );
		$new_sha256  = hash( 'sha256', $new_content );

		// Persist backup BEFORE modifying disk.
		$applying_state = array(
			'status'           => 'applying',
			'backup_content'   => $backup_content,
			'backup_sha256'    => $backup_sha256,
			'backup_existed'   => $backup_existed,
			'current_sha256'   => $backup_sha256,
			'applied_at'       => time(),
			'expires_at'       => 0,
			'token_hash'       => '',
			'last_result'      => 'applying',
			'last_http_status' => 0,
			'last_checked_at'  => time(),
			'last_crash_test'  => $last_crash_test,
		);
		$this->save_state( $applying_state );

		// Atomic locked write inside # BEGIN PulseInspector.
		if ( ! self::write_htaccess_locked( $path, $new_content ) ) {
			$applying_state['status']      = 'error';
			$applying_state['last_result'] = 'write_failed';
			$this->save_state( $applying_state );
			$this->logger->log( 'error', 'rollback', 'htaccess_write_failed', 'Atomic flock() write to .htaccess failed.' );

			return array(
				'success'       => false,
				'rolled_back'   => false,
				'http_status'   => 0,
				'backup_sha256' => $backup_sha256,
				'error'         => __( 'Atomic write to .htaccess failed.', 'pulseinspector' ),
			);
		}

		// Immediate HTTP loopback self-test (5-second timeout).
		$loopback    = $this->run_loopback_test();
		$http_status = (int) $loopback['http_status'];

		if ( ! $loopback['ok'] ) {
			// Instant automatic rollback!
			$restored        = self::write_htaccess_locked( $path, $backup_content );
			$restored_bytes  = self::read_htaccess_locked( $path );
			$restored_sha256 = is_string( $restored_bytes ) ? hash( 'sha256', $restored_bytes ) : '';
			$sha256_verified = $restored && '' !== $restored_sha256 && hash_equals( $backup_sha256, $restored_sha256 );

			wp_clear_scheduled_hook( self::CRON_HOOK );

			$rolled_back_state = array(
				'status'           => 'rolled_back',
				'backup_content'   => $backup_content,
				'backup_sha256'    => $backup_sha256,
				'backup_existed'   => $backup_existed,
				'current_sha256'   => $restored_sha256,
				'applied_at'       => time(),
				'expires_at'       => 0,
				'token_hash'       => '',
				'last_result'      => 'auto_rollback_loopback_failed',
				'last_http_status' => $http_status,
				'last_checked_at'  => time(),
				'last_crash_test'  => $last_crash_test,
			);
			$this->save_state( $rolled_back_state );

			if ( ! $is_crash_test ) {
				$this->logger->log(
					$sha256_verified ? 'warning' : 'critical',
					'rollback',
					'auto_rollback_triggered',
					sprintf(
						'Loopback self-test returned HTTP %d. Automatic rollback %s.',
						$http_status,
						$sha256_verified ? 'verified via SHA-256' : 'FAILED SHA-256 verification'
					),
					array(
						'http_status'     => $http_status,
						'loopback_error'  => (string) $loopback['error'],
						'backup_sha256'   => $backup_sha256,
						'restored_sha256' => $restored_sha256,
						'sha256_verified' => $sha256_verified,
					)
				);
			}

			return array(
				'success'         => false,
				'rolled_back'     => true,
				'http_status'     => $http_status,
				'error'           => (string) $loopback['error'],
				'backup_sha256'   => $backup_sha256,
				'restored_sha256' => $restored_sha256,
				'sha256_verified' => $sha256_verified,
			);
		}

		// Loopback returned HTTP 200 -> enter 10-minute confirmation window with one-time emergency token.
		$raw_token  = $this->generate_emergency_token();
		$token_hash = hash( 'sha256', $raw_token );
		$now        = time();
		$expires_at = $now + self::CONFIRM_WINDOW_SECONDS;

		$pending_state = array(
			'status'           => 'pending_confirmation',
			'backup_content'   => $backup_content,
			'backup_sha256'    => $backup_sha256,
			'backup_existed'   => $backup_existed,
			'current_sha256'   => $new_sha256,
			'applied_at'       => $now,
			'expires_at'       => $expires_at,
			'token_hash'       => $token_hash,
			'last_result'      => 'awaiting_confirmation',
			'last_http_status' => 200,
			'last_checked_at'  => $now,
			'last_crash_test'  => $last_crash_test,
		);
		$this->save_state( $pending_state );

		wp_clear_scheduled_hook( self::CRON_HOOK );
		wp_schedule_single_event( $expires_at, self::CRON_HOOK );

		$this->logger->log(
			'info',
			'rollback',
			'rules_applied_pending',
			'Rules written to .htaccess and loopback returned HTTP 200. Awaiting 10-minute confirmation.',
			array(
				'backup_sha256'  => $backup_sha256,
				'current_sha256' => $new_sha256,
				'expires_at'     => $expires_at,
			)
		);

		return array(
			'success'         => true,
			'rolled_back'     => false,
			'http_status'     => 200,
			'backup_sha256'   => $backup_sha256,
			'current_sha256'  => $new_sha256,
			'expires_at'      => $expires_at,
			'emergency_token' => $raw_token,
			'emergency_url'   => $this->get_emergency_rollback_url( $raw_token ),
		);
	}

	/**
	 * Performs an immediate HTTP loopback request to home_url( '/' ) with a 5-second timeout.
	 *
	 * @return array<string, mixed>
	 */
	public function run_loopback_test(): array {
		$url = add_query_arg(
			'pulseinspector_cb',
			rawurlencode( wp_generate_password( 8, false ) ),
			home_url( '/' )
		);

		$response = wp_remote_get(
			$url,
			array(
				'timeout'     => self::LOOPBACK_TIMEOUT,
				'redirection' => 3,
				'blocking'    => true,
				'sslverify'   => (bool) apply_filters( 'pulseinspector_loopback_ssl_verify', false ),
				'headers'     => array(
					'Cache-Control'          => 'no-cache, no-store',
					ProbeToken::HEADER_NAME  => ProbeToken::issue(),
				),
			)
		);

		if ( is_wp_error( $response ) ) {
			return array(
				'ok'          => false,
				'http_status' => 0,
				'error'       => $response->get_error_message(),
			);
		}

		$status_code = (int) wp_remote_retrieve_response_code( $response );

		if ( 200 !== $status_code ) {
			return array(
				'ok'          => false,
				'http_status' => $status_code,
				'error'       => sprintf(
					/* translators: %d: HTTP status code returned by the loopback test. */
					__( 'Loopback self-test returned HTTP %d instead of 200.', 'pulseinspector' ),
					$status_code
				),
			);
		}

		return array(
			'ok'          => true,
			'http_status' => 200,
			'error'       => '',
		);
	}

	/**
	 * Confirms a pending .htaccess change, cancelling the 10-minute auto-rollback timer and invalidating the emergency token.
	 *
	 * @return array<string, mixed>
	 */
	public function confirm(): array {
		$state = $this->get_state();

		if ( 'pending_confirmation' !== $state['status'] ) {
			return array(
				'success' => false,
				'message' => __( 'There are no pending .htaccess changes to confirm.', 'pulseinspector' ),
			);
		}

		wp_clear_scheduled_hook( self::CRON_HOOK );

		$state['status']          = 'confirmed';
		$state['expires_at']      = 0;
		$state['token_hash']      = '';
		$state['last_result']     = 'confirmed_by_admin';
		$state['last_checked_at'] = time();

		$this->save_state( $state );

		/**
		 * Fires after SafeRollback confirms legitimate .htaccess changes.
		 * Allows Integrity Watchdog to sync its .htaccess baseline automatically.
		 *
		 * @param string $sha256 Confirmed .htaccess SHA-256 hash.
		 */
		do_action( 'pulseinspector_htaccess_updated', (string) $state['current_sha256'] );

		$this->logger->log(
			'info',
			'rollback',
			'changes_confirmed',
			'Pending .htaccess changes confirmed by administrator.',
			array(
				'current_sha256' => (string) $state['current_sha256'],
			)
		);

		return array(
			'success' => true,
			'message' => __( 'Pending .htaccess changes have been confirmed.', 'pulseinspector' ),
		);
	}

	/**
	 * Rolls back .htaccess to the stored backup content and verifies SHA-256 integrity.
	 *
	 * @param string $reason Machine-readable rollback reason.
	 * @return array<string, mixed>
	 */
	public function rollback( string $reason = 'manual' ): array {
		$clean_reason = sanitize_key( $reason );
		if ( '' === $clean_reason ) {
			$clean_reason = 'manual';
		}

		$state = $this->get_state();
		$path  = self::get_validated_htaccess_path();

		if ( null === $path || '' === $state['backup_sha256'] ) {
			return array(
				'success'         => false,
				'sha256_verified' => false,
				'message'         => __( 'No valid backup snapshot is available for rollback.', 'pulseinspector' ),
			);
		}

		$backup_content  = (string) $state['backup_content'];
		$backup_sha256   = (string) $state['backup_sha256'];
		$restored        = self::write_htaccess_locked( $path, $backup_content );
		$after_bytes     = self::read_htaccess_locked( $path );
		$restored_sha256 = is_string( $after_bytes ) ? hash( 'sha256', $after_bytes ) : '';
		$sha256_verified = $restored && '' !== $restored_sha256 && hash_equals( $backup_sha256, $restored_sha256 );

		wp_clear_scheduled_hook( self::CRON_HOOK );

		$state['status']          = 'rolled_back';
		$state['current_sha256']  = $restored_sha256;
		$state['expires_at']      = 0;
		$state['token_hash']      = '';
		$state['last_result']     = 'rolled_back_' . $clean_reason;
		$state['last_checked_at'] = time();

		$this->save_state( $state );

		if ( $sha256_verified ) {
			/**
			 * Fires after SafeRollback restores .htaccess cleanly and verifies SHA-256.
			 * Allows Integrity Watchdog to sync its .htaccess baseline automatically.
			 *
			 * @param string $sha256 Restored .htaccess SHA-256 hash.
			 */
			do_action( 'pulseinspector_htaccess_updated', (string) $state['current_sha256'] );
		}

		$this->logger->log(
			$sha256_verified ? 'warning' : 'critical',
			'rollback',
			'rollback_' . $clean_reason,
			sprintf(
				'SafeRollback restored .htaccess (reason: %s, SHA-256 verified: %s).',
				$clean_reason,
				$sha256_verified ? 'yes' : 'no'
			),
			array(
				'reason'          => $clean_reason,
				'backup_sha256'   => $backup_sha256,
				'restored_sha256' => $restored_sha256,
				'sha256_verified' => $sha256_verified,
			)
		);

		return array(
			'success'         => $sha256_verified,
			'backup_sha256'   => $backup_sha256,
			'restored_sha256' => $restored_sha256,
			'sha256_verified' => $sha256_verified,
			'message'         => $sha256_verified
				? __( 'The .htaccess file has been rolled back and verified via SHA-256.', 'pulseinspector' )
				: __( 'Rollback attempted, but SHA-256 verification failed. Please inspect .htaccess.', 'pulseinspector' ),
		);
	}

	/**
	 * Executes a controlled SafeRollback crash test by writing an invalid directive inside # BEGIN PulseInspector.
	 * On Apache/LiteSpeed, loopback catches HTTP 500 and immediately restores the original SHA-256.
	 * On servers that ignore .htaccess (e.g., Nginx), immediately cleans up and restores the original file.
	 *
	 * @return array<string, mixed>
	 */
	public function run_crash_test(): array {
		$path = self::get_validated_htaccess_path();
		if ( null === $path ) {
			return array(
				'passed'  => false,
				'message' => __( 'Crash test aborted: invalid .htaccess path.', 'pulseinspector' ),
			);
		}

		$previous_state = $this->get_state();
		$pre_content    = self::read_htaccess_locked( $path );
		$pre_sha256     = is_string( $pre_content ) ? hash( 'sha256', $pre_content ) : '';

		$result = $this->apply_rules(
			array(
				'# PulseInspector Controlled SafeRollback Crash Test',
				'PulseInspectorInvalidDirectiveCrashTest 1',
			),
			true
		);

		// Restore production state separately from the planned crash-test result.
		$restored_state = $previous_state;
		if ( ! in_array( (string) $restored_state['status'], array( 'confirmed', 'pending_confirmation' ), true ) ) {
			$restored_state['status']           = 'idle';
			$restored_state['last_result']      = '';
			$restored_state['last_http_status'] = 0;
			$restored_state['expires_at']       = 0;
			$restored_state['token_hash']       = '';
		}

		// Expected path on Apache/LiteSpeed: loopback caught HTTP != 200 (typically 500) and auto-rolled back.
		if ( ! empty( $result['rolled_back'] ) ) {
			$sha256_ok       = ! empty( $result['sha256_verified'] );
			$http_status     = (int) ( $result['http_status'] ?? 0 );
			$restored_sha256 = (string) ( $result['restored_sha256'] ?? '' );

			$restored_state['current_sha256']  = $restored_sha256;
			$restored_state['last_crash_test'] = array(
				'status'          => $sha256_ok ? 'passed' : 'failed',
				'http_status'     => $http_status,
				'tested_at'       => time(),
				'verified_sha256' => $restored_sha256,
			);

			if ( ! $sha256_ok ) {
				$restored_state['status'] = 'error';
			}

			$this->save_state( $restored_state );

			$this->logger->log(
				$sha256_ok ? 'info' : 'critical',
				'rollback',
				$sha256_ok ? 'crash_test_passed' : 'crash_test_failed',
				sprintf(
					'Controlled SafeRollback crash test %s (caught HTTP %d, SHA-256 verified: %s).',
					$sha256_ok ? 'PASSED' : 'FAILED',
					$http_status,
					$sha256_ok ? 'yes' : 'no'
				),
				array(
					'http_status'     => $http_status,
					'backup_sha256'   => $pre_sha256,
					'restored_sha256' => $restored_sha256,
					'sha256_verified' => $sha256_ok,
				)
			);

			return array(
				'passed'          => $sha256_ok,
				'http_status'     => $http_status,
				'backup_sha256'   => (string) ( $result['backup_sha256'] ?? $pre_sha256 ),
				'restored_sha256' => $restored_sha256,
				'sha256_verified' => $sha256_ok,
				'engine_status'   => (string) $restored_state['status'],
				'message'         => $sha256_ok
					? sprintf(
						/* translators: %d: HTTP error status caught by loopback self-test. */
						__( 'Crash test PASSED: loopback caught HTTP %d and auto-rolled back .htaccess to its exact original SHA-256.', 'pulseinspector' ),
						$http_status
					)
					: __( 'Crash test caught failure, but post-rollback SHA-256 mismatch occurred.', 'pulseinspector' ),
			);
		}

		// Safety cleanup if server ignored .htaccess (e.g., Nginx or AllowOverride None) and returned 200.
		if ( ! empty( $result['success'] ) ) {
			$cleanup         = $this->rollback( 'crash_test_cleanup' );
			$restored_sha256 = (string) ( $cleanup['restored_sha256'] ?? '' );

			$restored_state['current_sha256']  = $restored_sha256;
			$restored_state['last_crash_test'] = array(
				'status'          => 'failed',
				'http_status'     => 200,
				'tested_at'       => time(),
				'verified_sha256' => $restored_sha256,
			);
			$this->save_state( $restored_state );

			return array(
				'passed'          => false,
				'http_status'     => 200,
				'backup_sha256'   => $pre_sha256,
				'restored_sha256' => $restored_sha256,
				'sha256_verified' => ! empty( $cleanup['sha256_verified'] ),
				'engine_status'   => (string) $restored_state['status'],
				'message'         => __( 'Web server returned HTTP 200 despite an invalid .htaccess directive (likely Nginx or AllowOverride None). Original .htaccess was safely restored.', 'pulseinspector' ),
			);
		}

		$restored_state['last_crash_test'] = array(
			'status'          => 'failed',
			'http_status'     => (int) ( $result['http_status'] ?? 0 ),
			'tested_at'       => time(),
			'verified_sha256' => $pre_sha256,
		);
		$this->save_state( $restored_state );

		return array(
			'passed'      => false,
			'http_status' => (int) ( $result['http_status'] ?? 0 ),
			'message'     => (string) ( $result['error'] ?? __( 'Crash test could not execute.', 'pulseinspector' ) ),
		);
	}

	/**
	 * Removes the # BEGIN PulseInspector block from .htaccess using locked write and resets engine state to idle.
	 *
	 * @return bool True if no block remained or block was cleanly stripped.
	 */
	public function remove_block(): bool {
		$path = self::get_validated_htaccess_path();
		if ( null === $path || ! is_file( $path ) ) {
			return true;
		}

		$current = self::read_htaccess_locked( $path );
		if ( ! is_string( $current ) ) {
			return false;
		}

		$ok = true;
		if ( false !== strpos( $current, self::MARKER_START ) ) {
			$cleaned = self::strip_marker_block( $current );
			$ok      = self::write_htaccess_locked( $path, $cleaned );
		}

		if ( $ok ) {
			wp_clear_scheduled_hook( self::CRON_HOOK );
			$after = self::read_htaccess_locked( $path );
			$state = $this->get_state();

			$state['status']           = 'idle';
			$state['current_sha256']   = is_string( $after ) ? hash( 'sha256', $after ) : '';
			$state['expires_at']       = 0;
			$state['token_hash']       = '';
			$state['last_result']      = 'block_removed';
			$state['last_checked_at']  = time();

			$this->save_state( $state );

			/**
			 * Fires after SafeRollback removes the PulseInspector .htaccess block cleanly.
			 *
			 * @param string $sha256 Updated .htaccess SHA-256 hash.
			 */
			do_action( 'pulseinspector_htaccess_updated', (string) $state['current_sha256'] );
		}

		return $ok;
	}

	/**
	 * Cron handler triggered when the 10-minute confirmation window expires.
	 *
	 * @return void
	 */
	public function handle_timeout_rollback(): void {
		$state = $this->get_state();

		if ( 'pending_confirmation' !== $state['status'] ) {
			return;
		}

		$this->rollback( 'confirmation_timeout' );
	}

	/**
	 * Lazy deadline fallback in case WP-Cron was delayed past the 10-minute window.
	 *
	 * @return void
	 */
	public function maybe_rollback_expired(): void {
		$state = $this->get_state();

		if ( 'pending_confirmation' !== $state['status'] ) {
			return;
		}

		$expires_at = (int) $state['expires_at'];
		if ( $expires_at > 0 && time() >= $expires_at ) {
			$this->rollback( 'confirmation_timeout' );
		}
	}

	/**
	 * Handles one-time emergency rollback requests authenticated by capability, nonce, and SHA-256 token hash.
	 *
	 * @return void
	 */
	public function handle_emergency_token_request(): void {
		if ( ! isset( $_GET[ self::EMERGENCY_QUERY_VAR ] ) ) {
			return;
		}

		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die(
				esc_html__( 'You do not have permission to perform an emergency rollback.', 'pulseinspector' ),
				esc_html__( 'Forbidden', 'pulseinspector' ),
				array( 'response' => 403 )
			);
		}

		$nonce = isset( $_GET['_wpnonce'] ) ? sanitize_text_field( wp_unslash( $_GET['_wpnonce'] ) ) : '';
		if ( ! wp_verify_nonce( $nonce, self::EMERGENCY_NONCE_ACTION ) ) {
			wp_die(
				esc_html__( 'Security verification failed for emergency rollback.', 'pulseinspector' ),
				esc_html__( 'Invalid Nonce', 'pulseinspector' ),
				array( 'response' => 403 )
			);
		}

		$raw_token = sanitize_text_field( wp_unslash( $_GET[ self::EMERGENCY_QUERY_VAR ] ) );
		$state     = $this->get_state();

		$valid = (
			'pending_confirmation' === $state['status'] &&
			'' !== $raw_token &&
			'' !== $state['token_hash'] &&
			time() <= (int) $state['expires_at'] &&
			hash_equals( (string) $state['token_hash'], hash( 'sha256', $raw_token ) )
		);

		if ( ! $valid ) {
			set_transient(
				'pulseinspector_admin_notice_' . get_current_user_id(),
				array(
					'type'    => 'error',
					'message' => __( 'Emergency rollback token is invalid, expired, or already used.', 'pulseinspector' ),
				),
				60
			);
			wp_safe_redirect( admin_url( 'admin.php?page=pulseinspector' ) );
			exit;
		}

		$result = $this->rollback( 'emergency_token' );

		set_transient(
			'pulseinspector_admin_notice_' . get_current_user_id(),
			array(
				'type'    => ! empty( $result['success'] ) ? 'success' : 'error',
				'message' => (string) ( $result['message'] ?? __( 'Emergency rollback completed.', 'pulseinspector' ) ),
			),
			60
		);

		wp_safe_redirect( admin_url( 'admin.php?page=pulseinspector' ) );
		exit;
	}

	/**
	 * Builds the authenticated one-time emergency rollback URL for the current admin session.
	 *
	 * @param string $raw_token One-time hex emergency token.
	 * @return string
	 */
	public function get_emergency_rollback_url( string $raw_token ): string {
		$url = add_query_arg(
			array(
				'page'                    => 'pulseinspector',
				self::EMERGENCY_QUERY_VAR => $raw_token,
			),
			admin_url( 'admin.php' )
		);

		return wp_nonce_url( $url, self::EMERGENCY_NONCE_ACTION );
	}

	/**
	 * Returns the merged SafeRollback state from pulseinspector_rollback_state.
	 *
	 * @return array<string, mixed>
	 */
	public function get_state(): array {
		$defaults = Activator::get_default_rollback_state();
		$stored   = get_option( Activator::OPTION_ROLLBACK_STATE, array() );

		if ( ! is_array( $stored ) ) {
			return $defaults;
		}

		$merged           = array_merge( $defaults, $stored );
		$default_ct       = isset( $defaults['last_crash_test'] ) && is_array( $defaults['last_crash_test'] ) ? $defaults['last_crash_test'] : array();
		$stored_ct        = isset( $stored['last_crash_test'] ) && is_array( $stored['last_crash_test'] ) ? $stored['last_crash_test'] : array();
		$merged['last_crash_test'] = array_merge( $default_ct, $stored_ct );

		return $merged;
	}

	/**
	 * Persists SafeRollback state in pulseinspector_rollback_state (strictly non-autoloaded).
	 *
	 * @param array<string, mixed> $state State array.
	 * @return void
	 */
	private function save_state( array $state ): void {
		update_option( Activator::OPTION_ROLLBACK_STATE, $state, false );
	}

	/**
	 * Generates a cryptographically secure 64-character hex token.
	 *
	 * @return string
	 */
	private function generate_emergency_token(): string {
		try {
			return bin2hex( random_bytes( 32 ) );
		} catch ( \Exception $e ) {
			return hash( 'sha256', wp_generate_password( 64, true, true ) . microtime( true ) );
		}
	}

	/**
	 * Returns the dedicated protected directory inside wp_upload_dir() used for transactional lock storage.
	 *
	 * @return string Directory path without trailing slash, or empty string on error.
	 */
	public static function get_lock_dir(): string {
		$upload_dir = wp_upload_dir();
		if ( ! is_array( $upload_dir ) || ! empty( $upload_dir['error'] ) || empty( $upload_dir['basedir'] ) ) {
			return '';
		}

		return rtrim( (string) $upload_dir['basedir'], '/\\' ) . DIRECTORY_SEPARATOR . 'pulseinspector';
	}

	/**
	 * Ensures the uploads/pulseinspector/ directory exists and is protected against directory listing and web access.
	 * Uses index.html (never index.php) and .htaccess deny rules so UploadsScanner never flags it.
	 *
	 * @return string Validated directory path, or empty string on failure.
	 */
	private static function ensure_lock_dir(): string {
		$dir = self::get_lock_dir();
		if ( '' === $dir ) {
			return '';
		}

		if ( is_link( $dir ) ) {
			return '';
		}

		if ( ! is_dir( $dir ) && ! wp_mkdir_p( $dir ) ) {
			return '';
		}

		$real_dir = realpath( $dir );
		if ( false === $real_dir || ! is_dir( $real_dir ) ) {
			return '';
		}

		$index_html    = $real_dir . DIRECTORY_SEPARATOR . 'index.html';
		$htaccess_file = $real_dir . DIRECTORY_SEPARATOR . '.htaccess';

		if ( ! is_file( $index_html ) || ! is_file( $htaccess_file ) ) {
			if ( ! function_exists( 'WP_Filesystem' ) ) {
				$file_php = ABSPATH . 'wp-admin/includes/file.php';
				if ( is_file( $file_php ) ) {
					require_once $file_php;
				}
			}

			global $wp_filesystem;
			if ( function_exists( 'WP_Filesystem' ) && WP_Filesystem() && is_object( $wp_filesystem ) ) {
				if ( ! is_file( $index_html ) ) {
					$wp_filesystem->put_contents( $index_html, '', FS_CHMOD_FILE );
				}
				if ( ! is_file( $htaccess_file ) ) {
					$deny_rules = "<IfModule mod_authz_core.c>\n\tRequire all denied\n</IfModule>\n<IfModule !mod_authz_core.c>\n\tOrder allow,deny\n\tDeny from all\n</IfModule>\n";
					$wp_filesystem->put_contents( $htaccess_file, $deny_rules, FS_CHMOD_FILE );
				}
			}
		}

		return $real_dir;
	}

	/**
	 * Returns deterministic site-isolated lock identifiers for shared-hosting diagnostics and testing.
	 * Lock file is stored inside wp_upload_dir()/pulseinspector/; MySQL GET_LOCK key is bound to DB_NAME + table prefix (<= 64 chars).
	 *
	 * @param string|null $htaccess_path Optional validated .htaccess path.
	 * @return array<string, string>
	 */
	public static function get_lock_identifiers( ?string $htaccess_path = null ): array {
		global $wpdb;

		$real_home = self::get_validated_home_dir();
		$site_seed = null !== $real_home ? $real_home : ( null !== $htaccess_path ? $htaccess_path : ABSPATH );
		$file_hash = substr( hash( 'sha256', 'pulseinspector_fs|' . $site_seed ), 0, 24 );

		$db_name   = defined( 'DB_NAME' ) ? (string) DB_NAME : '';
		$prefix    = isset( $wpdb ) && isset( $wpdb->prefix ) ? (string) $wpdb->prefix : 'wp_';
		$db_hash   = substr( hash( 'sha256', 'pulseinspector_db|' . $db_name . '|' . $prefix ), 0, 32 );
		$mysql_key = 'pulseinspector_tx_' . $db_hash; // 50 chars after prefix (< 64-char MySQL GET_LOCK limit).

		$lock_dir  = self::get_lock_dir();
		$lock_file = '' !== $lock_dir ? $lock_dir . DIRECTORY_SEPARATOR . 'pulseinspector_tx_' . $file_hash . '.lock' : '';

		return array(
			'lock_file' => $lock_file,
			'mysql_key' => $mysql_key,
		);
	}

	/**
	 * Acquires an exclusive non-blocking transactional mutex spanning the entire apply_rules() lifecycle.
	 * Uses a site-isolated flock() lock file inside wp_upload_dir()/pulseinspector/, with DB+prefix-isolated MySQL GET_LOCK() fallback.
	 *
	 * @param string $htaccess_path Validated .htaccess path.
	 * @return array<string, mixed>|null Lock descriptor on success, or null if another write is already in progress.
	 */
	private function acquire_transaction_lock( string $htaccess_path ): ?array {
		$ids      = self::get_lock_identifiers( $htaccess_path );
		$lock_dir = self::ensure_lock_dir();

		if ( '' !== $lock_dir && '' !== $ids['lock_file'] ) {
			$lock_file = $lock_dir . DIRECTORY_SEPARATOR . basename( $ids['lock_file'] );
			// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Transactional flock(LOCK_EX | LOCK_NB) mutex requires a native stream.
			$handle = fopen( $lock_file, 'c+b' );
			if ( false !== $handle ) {
				if ( flock( $handle, LOCK_EX | LOCK_NB ) ) {
					return array(
						'type'   => 'flock',
						'handle' => $handle,
					);
				}
				// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Closing contended lock handle.
				fclose( $handle );
				return null;
			}
		}

		global $wpdb;
		$lock_name = $ids['mysql_key'];

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Fallback transactional MySQL advisory lock.
		$acquired = $wpdb->get_var(
			$wpdb->prepare(
				'SELECT GET_LOCK(%s, 0)',
				$lock_name
			)
		);

		if ( '1' === (string) $acquired ) {
			return array(
				'type' => 'mysql',
				'name' => $lock_name,
			);
		}

		return null;
	}

	/**
	 * Releases the transactional mutex acquired by acquire_transaction_lock().
	 *
	 * @param array<string, mixed> $lock Lock descriptor.
	 * @return void
	 */
	private function release_transaction_lock( array $lock ): void {
		if ( 'flock' === ( $lock['type'] ?? '' ) && isset( $lock['handle'] ) && is_resource( $lock['handle'] ) ) {
			flock( $lock['handle'], LOCK_UN );
			// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Releasing transactional lock handle.
			fclose( $lock['handle'] );
			return;
		}

		if ( 'mysql' === ( $lock['type'] ?? '' ) && ! empty( $lock['name'] ) ) {
			global $wpdb;
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Releasing fallback MySQL advisory lock.
			$wpdb->get_var(
				$wpdb->prepare(
					'SELECT RELEASE_LOCK(%s)',
					(string) $lock['name']
				)
			);
		}
	}

	/**
	 * Writes all bytes to an already exclusively locked stream handle and flushes.
	 *
	 * @param resource $handle  Open stream handle with LOCK_EX.
	 * @param string   $content Bytes to write.
	 * @return bool
	 */
	private static function write_all_bytes( $handle, string $content ): bool {
		if ( ! rewind( $handle ) || ! ftruncate( $handle, 0 ) ) {
			return false;
		}

		$length  = strlen( $content );
		$written = 0;

		while ( $written < $length ) {
			// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite -- Atomic write inside active LOCK_EX.
			$bytes = fwrite( $handle, substr( $content, $written ) );
			if ( false === $bytes || 0 === $bytes ) {
				return false;
			}
			$written += $bytes;
		}

		return fflush( $handle );
	}
}
