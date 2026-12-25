<?php
/**
 * Critical files SHA-256 baseline watcher backed by {prefix}pulseinspector_file_hashes.
 * Tracks .htaccess, wp-config.php, and root index.php along with filesystem permission hygiene.
 *
 * @package PulseInspector\Modules\Integrity
 */

namespace PulseInspector\Modules\Integrity;

use PulseInspector\Core\Migrator;
use PulseInspector\Core\SafeRollback;

defined( 'ABSPATH' ) || exit;

/**
 * Class CriticalFilesWatcher
 */
final class CriticalFilesWatcher {

	/**
	 * Ordered allowlist of monitored critical file logical keys.
	 *
	 * @var array<int, string>
	 */
	public const MONITORED_FILES = array(
		'.htaccess',
		'wp-config.php',
		'index.php',
	);

	/**
	 * Scans all monitored critical files against stored SHA-256 baselines in {prefix}pulseinspector_file_hashes.
	 * Initializes baselines on first scan; never silently overwrites a baseline when a file is modified.
	 *
	 * @return array<string, mixed>
	 */
	public function scan(): array {
		$stored_map = $this->load_stored_hashes();
		$files      = array();
		$now_utc    = current_time( 'mysql', true );

		$modified_count   = 0;
		$missing_count    = 0;
		$perm_err_count   = 0;
		$perm_warn_count  = 0;
		$initialized_any  = false;

		foreach ( self::MONITORED_FILES as $key ) {
			$real_path   = $this->resolve_file_path( $key );
			$stored      = $stored_map[ $key ] ?? null;
			$recommended = $this->get_recommended_perms( $key );

			if ( null === $real_path || ! is_file( $real_path ) ) {
				$had_baseline = is_array( $stored ) && '' !== (string) ( $stored['file_hash'] ?? '' );
				$is_critical  = '.htaccess' !== $key || $had_baseline;

				if ( $had_baseline ) {
					$this->update_status_only( $key, 'missing', $now_utc );
				}

				if ( $is_critical ) {
					++$missing_count;
				}

				$files[ $key ] = array(
					'key'               => $key,
					'exists'            => false,
					'status'            => 'missing',
					'baseline_hash'     => $had_baseline ? (string) $stored['file_hash'] : '',
					'current_hash'      => '',
					'size_bytes'        => 0,
					'mtime'             => 0,
					'perms_octal'       => '',
					'perm_status'       => 'ok',
					'recommended_perms' => $recommended,
					'checked_at'        => time(),
				);
				continue;
			}

			$current_hash = hash_file( 'sha256', $real_path );
			$current_hash = is_string( $current_hash ) ? $current_hash : '';
			$size_bytes   = (int) filesize( $real_path );
			$mtime        = (int) filemtime( $real_path );
			$perm_info    = $this->evaluate_permissions( $key, $real_path );

			if ( 'err' === $perm_info['status'] ) {
				++$perm_err_count;
			} elseif ( 'warn' === $perm_info['status'] ) {
				++$perm_warn_count;
			}

			if ( null === $stored || '' === (string) ( $stored['file_hash'] ?? '' ) ) {
				$this->upsert_hash_row( $key, $current_hash, $size_bytes, $mtime, 'ok', $now_utc );
				$initialized_any = true;
				$file_status     = 'ok';
				$baseline_hash   = $current_hash;
			} elseif ( '' !== $current_hash && hash_equals( (string) $stored['file_hash'], $current_hash ) ) {
				$this->upsert_hash_row( $key, $current_hash, $size_bytes, $mtime, 'ok', $now_utc );
				$file_status   = 'ok';
				$baseline_hash = (string) $stored['file_hash'];
			} else {
				// Preserve the baseline hash until administrator explicitly accepts the change.
				$this->update_status_only( $key, 'modified', $now_utc );
				$file_status   = 'modified';
				$baseline_hash = (string) $stored['file_hash'];
				++$modified_count;
			}

			$files[ $key ] = array(
				'key'               => $key,
				'exists'            => true,
				'status'            => $file_status,
				'baseline_hash'     => $baseline_hash,
				'current_hash'      => $current_hash,
				'size_bytes'        => max( 0, $size_bytes ),
				'mtime'             => max( 0, $mtime ),
				'perms_octal'       => $perm_info['octal'],
				'perm_status'       => $perm_info['status'],
				'recommended_perms' => $recommended,
				'checked_at'        => time(),
			);
		}

		$overall = 'ok';
		if ( $modified_count > 0 || $missing_count > 0 || $perm_err_count > 0 ) {
			$overall = 'err';
		} elseif ( $perm_warn_count > 0 ) {
			$overall = 'warn';
		}

		return array(
			'status'           => $overall,
			'files'            => $files,
			'modified_count'   => $modified_count,
			'missing_count'    => $missing_count,
			'perm_err_count'   => $perm_err_count,
			'perm_warn_count'  => $perm_warn_count,
			'initialized_any'  => $initialized_any,
			'checked_at'       => time(),
		);
	}

	/**
	 * Accepts current on-disk file hash(es) as the new trusted baseline in {prefix}pulseinspector_file_hashes.
	 *
	 * @param string|null $file_key Specific file key (.htaccess, wp-config.php, index.php) or null for all.
	 * @return array<int, string> List of file keys whose baselines were updated.
	 */
	public function accept_baseline( ?string $file_key = null ): array {
		$targets = array();

		if ( null === $file_key || '' === $file_key ) {
			$targets = self::MONITORED_FILES;
		} elseif ( in_array( $file_key, self::MONITORED_FILES, true ) ) {
			$targets = array( $file_key );
		} else {
			return array();
		}

		$updated = array();
		$now_utc = current_time( 'mysql', true );

		foreach ( $targets as $key ) {
			$real_path = $this->resolve_file_path( $key );
			if ( null === $real_path || ! is_file( $real_path ) ) {
				continue;
			}

			$hash = hash_file( 'sha256', $real_path );
			if ( ! is_string( $hash ) || 64 !== strlen( $hash ) ) {
				continue;
			}

			$size  = max( 0, (int) filesize( $real_path ) );
			$mtime = max( 0, (int) filemtime( $real_path ) );

			if ( $this->upsert_hash_row( $key, $hash, $size, $mtime, 'ok', $now_utc ) ) {
				$updated[] = $key;
			}
		}

		return $updated;
	}

	/**
	 * Synchronizes the .htaccess baseline after legitimate SafeRollback confirm/rollback/remove operations.
	 *
	 * @return bool True if updated.
	 */
	public function sync_htaccess_baseline(): bool {
		$updated = $this->accept_baseline( '.htaccess' );
		return in_array( '.htaccess', $updated, true );
	}

	/**
	 * Resolves and validates a monitored critical file path safely via realpath().
	 *
	 * @param string $key Logical critical file key.
	 * @return string|null Validated absolute path, or null if not found/unsafe.
	 */
	public function resolve_file_path( string $key ): ?string {
		if ( '.htaccess' === $key ) {
			$path = SafeRollback::get_validated_htaccess_path();
			if ( null === $path || ! is_file( $path ) ) {
				return null;
			}
			$real = realpath( $path );
			return false !== $real ? $real : null;
		}

		$real_abspath = realpath( ABSPATH );
		if ( false === $real_abspath ) {
			return null;
		}

		if ( 'index.php' === $key ) {
			$candidate = $real_abspath . DIRECTORY_SEPARATOR . 'index.php';
			$real      = realpath( $candidate );
			if ( false === $real || dirname( $real ) !== $real_abspath || ! is_file( $real ) ) {
				return null;
			}
			return $real;
		}

		if ( 'wp-config.php' === $key ) {
			$in_root = $real_abspath . DIRECTORY_SEPARATOR . 'wp-config.php';
			if ( is_file( $in_root ) ) {
				$real = realpath( $in_root );
				if ( false !== $real && dirname( $real ) === $real_abspath ) {
					return $real;
				}
			}

			// Standard WordPress convention: one directory above ABSPATH when wp-settings.php is not there.
			$parent_dir = dirname( $real_abspath );
			if ( '' !== $parent_dir && $parent_dir !== $real_abspath ) {
				$in_parent = $parent_dir . DIRECTORY_SEPARATOR . 'wp-config.php';
				if ( is_file( $in_parent ) && ! is_file( $parent_dir . DIRECTORY_SEPARATOR . 'wp-settings.php' ) ) {
					$real = realpath( $in_parent );
					if ( false !== $real && dirname( $real ) === $parent_dir ) {
						return $real;
					}
				}
			}
		}

		return null;
	}

	/**
	 * Evaluates filesystem permissions for a critical file.
	 * Flags 0666/0777 (world-writable) as 'err' and group-writable permissions as 'warn'.
	 *
	 * @param string $key       Logical file key.
	 * @param string $real_path Validated absolute path.
	 * @return array<string, string>
	 */
	private function evaluate_permissions( string $key, string $real_path ): array {
		$raw_perms = fileperms( $real_path );
		if ( false === $raw_perms ) {
			return array(
				'octal'  => '',
				'status' => 'ok',
			);
		}

		$mode  = $raw_perms & 0777;
		$octal = sprintf( '0%03o', $mode );

		// Windows filesystems report emulated 0666 permissions; skip POSIX permission alarm on Windows.
		if ( DIRECTORY_SEPARATOR === '\\' ) {
			return array(
				'octal'  => $octal,
				'status' => 'ok',
			);
		}

		$world_writable = ( 0 !== ( $mode & 0002 ) );
		$group_writable = ( 0 !== ( $mode & 0020 ) );

		if ( 'wp-config.php' === $key || '.htaccess' === $key ) {
			if ( $world_writable ) {
				return array(
					'octal'  => $octal,
					'status' => 'err',
				);
			}
			if ( $group_writable ) {
				return array(
					'octal'  => $octal,
					'status' => 'warn',
				);
			}
		} elseif ( $world_writable ) {
			return array(
				'octal'  => $octal,
				'status' => 'err',
			);
		}

		return array(
			'octal'  => $octal,
			'status' => 'ok',
		);
	}

	/**
	 * Returns recommended POSIX permissions string for a critical file.
	 *
	 * @param string $key Logical file key.
	 * @return string
	 */
	private function get_recommended_perms( string $key ): string {
		if ( 'wp-config.php' === $key ) {
			return '0640 / 0600';
		}

		return '0644';
	}

	/**
	 * Loads all stored critical file baseline rows keyed by file_path.
	 *
	 * @return array<string, array<string, mixed>>
	 */
	private function load_stored_hashes(): array {
		global $wpdb;

		if ( ! Migrator::table_exists( 'file_hashes' ) ) {
			return array();
		}

		$table = Migrator::get_table_name( 'file_hashes' );

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Reading fresh baseline hashes during explicit integrity scan.
		$rows = $wpdb->get_results(
			$wpdb->prepare(
				'SELECT file_path, file_hash, file_size, file_mtime, status, checked_at FROM %i WHERE file_path IN (%s, %s, %s)',
				$table,
				'.htaccess',
				'wp-config.php',
				'index.php'
			),
			ARRAY_A
		);

		$map = array();
		if ( is_array( $rows ) ) {
			foreach ( $rows as $row ) {
				if ( is_array( $row ) && isset( $row['file_path'] ) ) {
					$map[ (string) $row['file_path'] ] = $row;
				}
			}
		}

		return $map;
	}

	/**
	 * Inserts or updates a baseline row in {prefix}pulseinspector_file_hashes.
	 *
	 * @param string $file_path  Logical file key.
	 * @param string $file_hash  SHA-256 hex digest.
	 * @param int    $file_size  File size in bytes.
	 * @param int    $file_mtime File modification timestamp.
	 * @param string $status     Row status (ok / modified / missing).
	 * @param string $checked_at UTC MySQL datetime.
	 * @return bool
	 */
	private function upsert_hash_row(
		string $file_path,
		string $file_hash,
		int $file_size,
		int $file_mtime,
		string $status,
		string $checked_at
	): bool {
		global $wpdb;

		if ( ! Migrator::table_exists( 'file_hashes' ) ) {
			return false;
		}

		$table = Migrator::get_table_name( 'file_hashes' );

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Upserting trusted critical file baseline hash.
		$res = $wpdb->query(
			$wpdb->prepare(
				'INSERT INTO %i (file_path, file_hash, file_size, file_mtime, status, checked_at)
				VALUES (%s, %s, %d, %d, %s, %s)
				ON DUPLICATE KEY UPDATE
					file_hash = %s,
					file_size = %d,
					file_mtime = %d,
					status = %s,
					checked_at = %s',
				$table,
				$file_path,
				$file_hash,
				$file_size,
				$file_mtime,
				$status,
				$checked_at,
				$file_hash,
				$file_size,
				$file_mtime,
				$status,
				$checked_at
			)
		);

		return false !== $res;
	}

	/**
	 * Updates only the status and checked_at timestamp without overwriting the trusted baseline hash.
	 *
	 * @param string $file_path  Logical file key.
	 * @param string $status     New status (modified / missing).
	 * @param string $checked_at UTC MySQL datetime.
	 * @return void
	 */
	private function update_status_only( string $file_path, string $status, string $checked_at ): void {
		global $wpdb;

		if ( ! Migrator::table_exists( 'file_hashes' ) ) {
			return;
		}

		$table = Migrator::get_table_name( 'file_hashes' );

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Updating critical file alert status without modifying baseline hash.
		$wpdb->query(
			$wpdb->prepare(
				'UPDATE %i SET status = %s, checked_at = %s WHERE file_path = %s',
				$table,
				$status,
				$checked_at,
				$file_path
			)
		);
	}
}
