<?php
/**
 *
 * @package    WordPress
 * @subpackage JSON API
 */

namespace WP\OAuth2\Tokens;

use WP_Error;
use WP\OAuth2;
use WP\OAuth2\Client;
use WP_User;
use WP_User_Query;

/**
 * Refresh token.
 *
 * Issued alongside an expiring access token from the authorization_code
 * grant, and exchanged for a new pair at the token endpoint. Each refresh
 * token works once: using it deletes it.
 *
 * Stored as user meta under its own prefix, so it is never listed or
 * accepted as an access token.
 */
class Refresh_Token extends Token {
	const META_PREFIX = '_oauth2_refresh_';
	const KEY_LENGTH  = 32;

	/**
	 * Get the meta prefix.
	 *
	 * @return string Meta prefix.
	 */
	protected function get_meta_prefix() {
		return static::META_PREFIX;
	}

	/**
	 * Get the client the token was issued to.
	 *
	 * A CIMD client whose security-relevant metadata changed since the token
	 * was issued no longer matches, so its old refresh tokens stop working.
	 *
	 * @return Client|null Client, or null if it no longer exists or no longer matches.
	 */
	public function get_client() {
		$client = OAuth2\get_client( $this->value['client'] ?? '' );
		if ( ! $client instanceof Client ) {
			return null;
		}

		if ( $client->is_cimd() ) {
			$generation = $this->value['client_generation'] ?? '';
			if ( ! is_string( $generation ) || '' === $generation || ! hash_equals( $client->get_cimd_generation(), $generation ) ) {
				return null;
			}
		}

		return $client;
	}

	/**
	 * Get the key of the access token issued with this refresh token.
	 *
	 * @return string Access token key.
	 */
	public function get_access_token_key() {
		return isset( $this->value['access_token'] ) && is_string( $this->value['access_token'] ) ? $this->value['access_token'] : '';
	}

	/**
	 * Get the scopes granted to the token.
	 *
	 * @return string[]|null Granted scopes, or null if the token is not limited to any.
	 */
	public function get_scopes() {
		if ( ! isset( $this->value['scope'] ) || ! is_array( $this->value['scope'] ) ) {
			return null;
		}

		return array_values( $this->value['scope'] );
	}

	/**
	 * Get the resource the token was issued for.
	 *
	 * @return string|null Resource URL (RFC 8707), or null if the token is not limited to one.
	 */
	public function get_resource() {
		return isset( $this->value['resource'] ) && is_string( $this->value['resource'] ) ? $this->value['resource'] : null;
	}

	/**
	 * Get expiration timestamp.
	 *
	 * @return int|null Expiration timestamp, or null if the token does not expire.
	 */
	public function get_expiration_time() {
		return isset( $this->value['expires'] ) ? (int) $this->value['expires'] : null;
	}

	/**
	 * Check if the token has expired.
	 *
	 * @return bool True if the token has expired, false otherwise.
	 */
	public function is_expired() {
		$expires = $this->get_expiration_time();

		return null !== $expires && time() >= $expires;
	}

	/**
	 * Check if the token is valid.
	 *
	 * @return bool True if the token is valid, false otherwise.
	 */
	public function is_valid() {
		return ! $this->is_expired();
	}

	/**
	 * Use up the token by deleting it.
	 *
	 * Only one of several requests using the same token at once can delete
	 * it, so only that one may issue new tokens.
	 *
	 * @return bool True if this call deleted the token, false if it was already gone.
	 */
	public function claim() {
		return (bool) delete_user_meta( $this->get_user_id(), wp_slash( $this->get_meta_key() ) );
	}

	/**
	 * Get a token by ID.
	 *
	 * @param string $id Token ID.
	 *
	 * @return static|null Token if ID is found, null otherwise.
	 */
	public static function get_by_id( $id ) {
		if ( ! is_string( $id ) || '' === $id ) {
			return null;
		}

		$key   = static::META_PREFIX . $id;
		$query = new WP_User_Query(
			[
				'number'      => 1,
				'count_total' => false,

				// An EXISTS query limited to one row, so the performance warning does not apply.
				'meta_query'  => [ // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_query
					[
						'key'     => $key,
						'compare' => 'EXISTS',
					],
				],
			]
		);

		$results = $query->get_results();
		if ( empty( $results ) ) {
			return null;
		}

		$user  = $results[0];
		$value = get_user_meta( $user->ID, wp_slash( $key ), false );
		if ( empty( $value ) || ! is_array( $value[0] ) ) {
			return null;
		}

		return new static( $user, $id, $value[0] );
	}

	/**
	 * Create a refresh token paired with an access token.
	 *
	 * @param Client       $client       Client the tokens are issued to.
	 * @param WP_User      $user         User the tokens act for.
	 * @param Access_Token $access_token Access token issued with this refresh token.
	 *
	 * @return static|WP_Error Token instance, or error on failure.
	 */
	public static function create( Client $client, WP_User $user, Access_Token $access_token ) {
		$data = [
			'client'       => $client->get_id(),
			'created'      => time(),
			'access_token' => $access_token->get_key(),
		];

		$access_value = $access_token->get_value();
		if ( isset( $access_value['client_generation'] ) ) {
			$data['client_generation'] = $access_value['client_generation'];
		}

		$scopes = $access_token->get_scopes();
		if ( null !== $scopes ) {
			$data['scope'] = $scopes;
		}

		$resource = $access_token->get_resource();
		if ( null !== $resource ) {
			$data['resource'] = $resource;
		}

		/**
		 * Filter the lifetime of refresh tokens.
		 *
		 * Each refresh issues a new refresh token with a fresh lifetime, so
		 * this is how long a client can go without refreshing.
		 *
		 * @param int|null $ttl    Lifetime in seconds, or null for refresh tokens that do not expire. Default null.
		 * @param Client   $client Client the token is issued to.
		 */
		$ttl = apply_filters( 'oauth2.refresh_token.ttl', null, $client );
		if ( is_numeric( $ttl ) && (int) $ttl > 0 ) {
			$data['expires'] = time() + (int) $ttl;
		}

		$key    = wp_generate_password( static::KEY_LENGTH, false );
		$result = add_user_meta( $user->ID, wp_slash( static::META_PREFIX . $key ), wp_slash( $data ), true );
		if ( ! $result ) {
			return new WP_Error(
				'oauth2.tokens.refresh_token.create.could_not_create',
				__( 'Unable to create refresh token.', 'oauth2' )
			);
		}

		return new static( $user, $key, $data );
	}

	/**
	 * Delete the refresh tokens paired with an access token.
	 *
	 * @param WP_User $user             User the tokens belong to.
	 * @param string  $access_token_key Key of the access token.
	 */
	public static function revoke_for_access_token( WP_User $user, $access_token_key ) {
		foreach ( get_user_meta( $user->ID ) as $meta_key => $values ) {
			if ( strpos( $meta_key, static::META_PREFIX ) !== 0 ) {
				continue;
			}

			$value = maybe_unserialize( $values[0] );
			if ( is_array( $value ) && isset( $value['access_token'] ) && $value['access_token'] === $access_token_key ) {
				delete_user_meta( $user->ID, wp_slash( $meta_key ) );
			}
		}
	}
}
