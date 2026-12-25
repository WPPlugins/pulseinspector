<?php
/**
 * Administrator user roster watcher — detects unapproved administrator accounts.
 *
 * @package PulseInspector\Modules\Integrity
 */

namespace PulseInspector\Modules\Integrity;

use PulseInspector\Core\Plugin;

defined( 'ABSPATH' ) || exit;

/**
 * Class AdminWatcher
 */
final class AdminWatcher {

	/**
	 * Compares current administrator accounts against the approved baseline stored in pulseinspector_settings.
	 * Automatically initializes the approved baseline on the very first run.
	 *
	 * @return array<string, mixed>
	 */
	public function check(): array {
		$current  = $this->get_current_admins();
		$settings = Plugin::get_settings();
		$approved = isset( $settings['integrity']['approved_admins'] ) && is_array( $settings['integrity']['approved_admins'] )
			? $settings['integrity']['approved_admins']
			: array();

		$initialized = false;
		if ( empty( $approved ) && ! empty( $current ) ) {
			$approved                                 = $current;
			$settings['integrity']['approved_admins'] = $approved;
			Plugin::save_settings( $settings );
			$initialized = true;
		}

		$approved_by_id = array();
		foreach ( $approved as $item ) {
			if ( is_array( $item ) && isset( $item['id'] ) ) {
				$approved_by_id[ (int) $item['id'] ] = (string) ( $item['login'] ?? '' );
			}
		}

		$current_by_id = array();
		$new_admins    = array();
		foreach ( $current as $admin ) {
			$uid                   = (int) $admin['id'];
			$login                 = (string) $admin['login'];
			$current_by_id[ $uid ] = $login;

			if ( ! isset( $approved_by_id[ $uid ] ) || $approved_by_id[ $uid ] !== $login ) {
				$new_admins[] = $admin;
			}
		}

		$removed_admins = array();
		foreach ( $approved_by_id as $uid => $login ) {
			if ( ! isset( $current_by_id[ $uid ] ) ) {
				$removed_admins[] = array(
					'id'    => $uid,
					'login' => $login,
				);
			}
		}

		$status = ! empty( $new_admins ) ? 'err' : 'ok';

		return array(
			'status'         => $status,
			'current_admins' => $current,
			'approved_count' => count( $approved_by_id ),
			'current_count'  => count( $current ),
			'new_admins'     => $new_admins,
			'removed_admins' => $removed_admins,
			'initialized'    => $initialized,
			'checked_at'     => time(),
		);
	}

	/**
	 * Saves the current administrator list as the approved baseline in pulseinspector_settings.
	 *
	 * @return array<int, array<string, mixed>> Saved list of approved administrators.
	 */
	public function approve_current_admins(): array {
		$current                                  = $this->get_current_admins();
		$settings                                 = Plugin::get_settings();
		$settings['integrity']['approved_admins'] = $current;
		Plugin::save_settings( $settings );

		return $current;
	}

	/**
	 * Retrieves current WordPress users holding the administrator role (ID and login only, no emails/PII).
	 *
	 * @return array<int, array<string, mixed>>
	 */
	public function get_current_admins(): array {
		$users = get_users(
			array(
				'role'    => 'administrator',
				'fields'  => array( 'ID', 'user_login' ),
				'orderby' => 'ID',
				'order'   => 'ASC',
			)
		);

		$list = array();
		foreach ( $users as $user ) {
			if ( is_object( $user ) && isset( $user->ID ) ) {
				$list[] = array(
					'id'    => (int) $user->ID,
					'login' => sanitize_user( (string) ( $user->user_login ?? '' ), true ),
				);
			}
		}

		return $list;
	}
}
