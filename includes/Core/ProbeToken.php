<?php
/**
 * One-time short-lived cryptographic token generator and verifier for internal loopback/probe requests.
 * Prevents external clients from bypassing TrafficCollector or .htaccess via static query/header values.
 *
 * @package PulseInspector\Core
 */

namespace PulseInspector\Core;

defined( 'ABSPATH' ) || exit;

/**
 * Class ProbeToken
 */
final class ProbeToken {

	/**
	 * HTTP header name used to pass the one-time internal probe token.
	 *
	 * @var string
	 */
	public const HEADER_NAME = 'X-PulseInspector-Probe-Token';

	/**
	 * Server superglobal key corresponding to HEADER_NAME.
	 *
	 * @var string
	 */
	public const SERVER_KEY = 'HTTP_X_PULSEINSPECTOR_PROBE_TOKEN';

	/**
	 * Token validity window in seconds.
	 *
	 * @var int
	 */
	private const TTL_SECONDS = 30;

	/**
	 * Issues a single-use cryptographic probe token and stores its SHA-256 hash briefly on the server.
	 *
	 * @return string Raw 32-character hex token for the outgoing loopback header.
	 */
	public static function issue(): string {
		try {
			$raw = bin2hex( random_bytes( 16 ) );
		} catch ( \Exception $e ) {
			$raw = substr( hash( 'sha256', wp_generate_password( 32, true, true ) . microtime( true ) ), 0, 32 );
		}

		$key = self::transient_key( $raw );
		set_transient( $key, hash( 'sha256', $raw ), self::TTL_SECONDS );

		return $raw;
	}

	/**
	 * Verifies and immediately consumes a one-time probe token from an incoming HTTP request.
	 *
	 * @param string $raw_token Raw token value from X-PulseInspector-Probe-Token header.
	 * @return bool True only if token is valid, unexpired, and not previously consumed.
	 */
	public static function consume( string $raw_token ): bool {
		$clean = trim( sanitize_text_field( $raw_token ) );
		if ( 32 !== strlen( $clean ) || 1 !== preg_match( '/^[a-f0-9]{32}$/', $clean ) ) {
			return false;
		}

		$key    = self::transient_key( $clean );
		$stored = get_transient( $key );

		if ( ! is_string( $stored ) || '' === $stored ) {
			return false;
		}

		// Burn immediately on first check (strictly single-use).
		delete_transient( $key );

		return hash_equals( $stored, hash( 'sha256', $clean ) );
	}

	/**
	 * Derives a compact transient key for a probe token.
	 *
	 * @param string $raw_token 32-char hex token.
	 * @return string
	 */
	private static function transient_key( string $raw_token ): string {
		return 'pulseinspector_pt_' . substr( hash( 'sha256', $raw_token ), 0, 16 );
	}
}
