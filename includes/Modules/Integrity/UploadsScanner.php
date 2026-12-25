<?php
/**
 * Safe recursive scanner detecting executable PHP files inside wp-content/uploads/.
 * Enforces strict shared-hosting time and file-count budgets and never follows symlinks.
 *
 * @package PulseInspector\Modules\Integrity
 */

namespace PulseInspector\Modules\Integrity;

defined( 'ABSPATH' ) || exit;

/**
 * Class UploadsScanner
 */
final class UploadsScanner {

	/**
	 * Suspicious executable PHP extensions flagged inside uploads/.
	 *
	 * @var array<int, string>
	 */
	private const DANGEROUS_EXTENSIONS = array(
		'php',
		'phtml',
		'phar',
		'php5',
		'php7',
		'php8',
	);

	/**
	 * Maximum number of filesystem entries inspected per scan (shared-hosting guardrail).
	 *
	 * @var int
	 */
	private const MAX_ENTRIES = 15000;

	/**
	 * Maximum wall-clock scan duration in seconds.
	 *
	 * @var float
	 */
	private const MAX_SECONDS = 5.0;

	/**
	 * Maximum directory recursion depth.
	 *
	 * @var int
	 */
	private const MAX_DEPTH = 12;

	/**
	 * Maximum number of findings returned in the report payload.
	 *
	 * @var int
	 */
	private const MAX_FINDINGS = 100;

	/**
	 * Recursively scans wp-content/uploads/ for executable PHP files.
	 *
	 * @return array<string, mixed>
	 */
	public function scan(): array {
		$upload_dir = wp_upload_dir( null, false );
		$base_dir   = isset( $upload_dir['basedir'] ) ? (string) $upload_dir['basedir'] : '';
		$real_base  = '' !== $base_dir ? realpath( $base_dir ) : false;
		$now        = time();

		if ( false === $real_base || ! is_dir( $real_base ) || ! is_readable( $real_base ) ) {
			return array(
				'status'        => 'ok',
				'found_files'   => array(),
				'found_total'   => 0,
				'scanned_files' => 0,
				'elapsed_ms'    => 0,
				'truncated'     => false,
				'checked_at'    => $now,
			);
		}

		$normalized_base = rtrim( str_replace( '\\', '/', $real_base ), '/' ) . '/';
		$start_time      = microtime( true );
		$found_files     = array();
		$found_total     = 0;
		$scanned_files   = 0;
		$truncated       = false;

		// Iterative BFS queue avoids deep PHP recursion and never follows symlinks.
		$queue = array(
			array(
				'dir'   => $real_base,
				'depth' => 0,
			),
		);

		while ( ! empty( $queue ) ) {
			if ( $scanned_files >= self::MAX_ENTRIES || ( microtime( true ) - $start_time ) >= self::MAX_SECONDS ) {
				$truncated = true;
				break;
			}

			$current = array_shift( $queue );
			$dir     = (string) $current['dir'];
			$depth   = (int) $current['depth'];

			try {
				$iterator = new \FilesystemIterator(
					$dir,
					\FilesystemIterator::SKIP_DOTS | \FilesystemIterator::CURRENT_AS_FILEINFO
				);
			} catch ( \Exception $e ) {
				continue;
			}

			foreach ( $iterator as $entry ) {
				if ( $scanned_files >= self::MAX_ENTRIES || ( microtime( true ) - $start_time ) >= self::MAX_SECONDS ) {
					$truncated = true;
					break 2;
				}

				// Never follow symbolic links to prevent symlink loops or directory escape.
				if ( $entry->isLink() ) {
					continue;
				}

				++$scanned_files;

				if ( $entry->isDir() ) {
					if ( $depth < self::MAX_DEPTH ) {
						$sub_path = $entry->getPathname();
						$real_sub = realpath( $sub_path );
						if ( false !== $real_sub ) {
							$norm_sub = rtrim( str_replace( '\\', '/', $real_sub ), '/' ) . '/';
							if ( 0 === strpos( $norm_sub, $normalized_base ) ) {
								$queue[] = array(
									'dir'   => $real_sub,
									'depth' => $depth + 1,
								);
							}
						}
					}
					continue;
				}

				if ( ! $entry->isFile() ) {
					continue;
				}

				$ext = strtolower( (string) $entry->getExtension() );
				if ( ! in_array( $ext, self::DANGEROUS_EXTENSIONS, true ) ) {
					continue;
				}

				$real_file = realpath( $entry->getPathname() );
				if ( false === $real_file ) {
					continue;
				}

				$norm_file = str_replace( '\\', '/', $real_file );
				if ( 0 !== strpos( $norm_file, $normalized_base ) ) {
					continue;
				}

				$rel_path = substr( $norm_file, strlen( $normalized_base ) );
				++$found_total;

				if ( count( $found_files ) < self::MAX_FINDINGS ) {
					$found_files[] = array(
						'path'       => 'wp-content/uploads/' . ltrim( $rel_path, '/' ),
						'size_bytes' => max( 0, (int) $entry->getSize() ),
						'mtime'      => max( 0, (int) $entry->getMTime() ),
					);
				}
			}
		}

		$elapsed_ms = (int) round( ( microtime( true ) - $start_time ) * 1000 );
		$status     = 'ok';
		if ( $found_total > 0 ) {
			$status = 'err';
		} elseif ( $truncated ) {
			$status = 'warn';
		}

		return array(
			'status'        => $status,
			'found_files'   => $found_files,
			'found_total'   => $found_total,
			'scanned_files' => $scanned_files,
			'elapsed_ms'    => $elapsed_ms,
			'truncated'     => $truncated,
			'checked_at'    => $now,
		);
	}
}
