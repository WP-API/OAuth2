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
use WP\OAuth2\ClientInterface;
use WP_Query;
use WP_User;
use WP_User_Query;

class Access_Token extends Token {
	const META_PREFIX        = '_oauth2_access_';
	const KEY_LENGTH         = 12;
	const CLIENT_META_PREFIX = '_oauth2_client_token_';

	/**
	 * @return string Meta prefix. Client tokens use a distinct prefix because
	 *               they are stored as post meta on the Client post rather
	 *               than user meta.
	 */
	protected function get_meta_prefix() {
		return $this->is_client_token() ? static::CLIENT_META_PREFIX : static::META_PREFIX;
	}

	/**
	 * Get client for the token.
	 *
	 * @return ClientInterface|null
	 */
	public function get_client() {
		$client = OAuth2\get_client( $this->value['client'] );

		if ( $client instanceof Client && $client->is_cimd() ) {
			$generation = $this->value['client_generation'] ?? '';
			if ( ! is_string( $generation ) || '' === $generation || ! hash_equals( $client->get_cimd_generation(), $generation ) ) {
				return null;
			}
		}

		return $client;
	}

	/**
	 * Get creation time for the token.
	 *
	 * @return int Creation timestamp.
	 */
	public function get_creation_time() {
		return $this->value['created'];
	}

	/**
	 * Get the scopes granted to the token.
	 *
	 * @return string[]|null Granted scopes, or null if the token is not limited
	 *                       to any. Tokens issued before scopes were supported
	 *                       have none.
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
	 * Check whether the token allows a scope.
	 *
	 * @param string $scope Scope name.
	 * @return bool True if the token is not limited, or was granted the scope.
	 */
	public function has_scope( $scope ) {
		$scopes = $this->get_scopes();

		return null === $scopes || in_array( $scope, $scopes, true );
	}

	/**
	 * Get a meta value for the token.
	 *
	 * This is used to store additional information on the token itself, such
	 * as a description for the token.
	 *
	 * @param string $key           Meta key to fetch.
	 * @param mixed  $default_value Value to return if key is unavailable.
	 *
	 * @return mixed Value if available, or value of `$default_value` if not found.
	 */
	public function get_meta( $key, $default_value = null ) {
		if ( empty( $this->value['meta'] ) || ! isset( $this->value['meta'][ $key ] ) ) {
			return null;
		}

		return $this->value['meta'][ $key ];
	}

	/**
	 * Set a meta value for the token.
	 *
	 * This is used to store additional information on the token itself, such
	 * as a description for the token.
	 *
	 * @param string $key   Meta key to set.
	 * @param mixed  $value Value to set on the key.
	 *
	 * @return bool True if meta was set, false otherwise.
	 */
	public function set_meta( $key, $value ) {
		if ( empty( $this->value['meta'] ) ) {
			$this->value['meta'] = [];
		}
		$this->value['meta'][ $key ] = $value;

		if ( $this->is_client_token() ) {
			$client = $this->get_client();
			if ( ! $client instanceof Client ) {
				return false;
			}

			return (bool) update_post_meta(
				$client->get_post_id(),
				wp_slash( $this->get_meta_key() ),
				wp_slash( $this->value )
			);
		}

		return (bool) update_user_meta( $this->get_user_id(), wp_slash( $this->get_meta_key() ), wp_slash( $this->value ) );
	}

	/**
	 * Revoke the token, and any refresh token issued with it.
	 *
	 * @return bool|WP_Error True if succeeded, error otherwise.
	 */
	public function revoke() {
		if ( $this->is_client_token() ) {
			$client = $this->get_client();
			if ( ! $client instanceof Client ) {
				return new WP_Error(
					'oauth2.tokens.access_token.revoke.no_client',
					__( 'Could not find client for token.', 'oauth2' )
				);
			}

			$success = delete_post_meta( $client->get_post_id(), $this->get_meta_key() );
		} else {
			$success = delete_user_meta( $this->get_user_id(), $this->get_meta_key() );
			Refresh_Token::revoke_for_access_token( $this->user, $this->key );
		}

		if ( ! $success ) {
			return new WP_Error(
				'oauth2.tokens.access_token.revoke.could_not_revoke',
				__( 'Could not revoke the token.', 'oauth2' )
			);
		}

		return true;
	}

	/**
	 * Get a token by ID.
	 *
	 * @param string $id Token ID.
	 *
	 * @return static|null Token if ID is found, null otherwise.
	 */
	public static function get_by_id( $id ) {
		// First try to find as a user token
		$key  = static::META_PREFIX . $id;
		$args = [
			'number'      => 1,
			'count_total' => false,

			// We use an EXISTS query here, limited by 1, so we can ignore
			// the performance warning.
			'meta_query'  => [ // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_query
				[
					'key'     => $key,
					'compare' => 'EXISTS',
				],
			],
		];

		$query   = new WP_User_Query( $args );
		$results = $query->get_results();
		if ( ! empty( $results ) ) {
			$user  = $results[0];
			$value = get_user_meta( $user->ID, wp_slash( $key ), false );
			if ( ! empty( $value ) ) {
				return new static( $user, $id, $value[0] );
			}
		}

		// If not found as user token, try as client token
		return static::get_client_token_by_id( $id );
	}

	/**
	 * Get a client token by ID.
	 *
	 * @param string $id Token ID.
	 *
	 * @return static|null Token if ID is found, null otherwise.
	 */
	private static function get_client_token_by_id( $id ) {
		$key  = static::CLIENT_META_PREFIX . $id;
		$args = [
			'post_type'      => Client::POST_TYPE,
			'post_status'    => 'publish',
			'posts_per_page' => 1,
			'meta_query'     => [ // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_query
				[
					'key'     => $key,
					'compare' => 'EXISTS',
				],
			],
		];

		$query = new WP_Query( $args );
		if ( empty( $query->posts ) ) {
			return null;
		}

		$post  = $query->posts[0];
		$value = get_post_meta( $post->ID, $key, true );
		if ( empty( $value ) ) {
			return null;
		}

		return new static( null, $id, $value );
	}

	/**
	 * Get all tokens for the specified user.
	 *
	 * @return static[] List of tokens.
	 */
	public static function get_for_user( WP_User $user ) {
		$meta   = get_user_meta( $user->ID );
		$tokens = [];
		foreach ( $meta as $key => $values ) {
			if ( strpos( $key, static::META_PREFIX ) !== 0 ) {
				continue;
			}

			$real_key = substr( $key, strlen( static::META_PREFIX ) );
			$value    = maybe_unserialize( $values[0] );
			$tokens[] = new static( $user, $real_key, $value );
		}

		return $tokens;
	}

	/**
	 * Creates a new token for the given client and user.
	 *
	 * @param Client      $client
	 * @param WP_User     $user
	 * @param array       $meta              Meta to store on the token.
	 * @param string|null $client_generation Generation to stamp a CIMD token with, the client's current one if null.
	 * @param array       $args {
	 *     Optional. Extra token data.
	 *
	 *     @type string[]|null $scopes     Scopes to grant, or null for a token that is not limited.
	 *     @type int|null      $expires_in Lifetime in seconds, or null for a token that does not expire.
	 *     @type string|null   $resource   Resource the token is for (RFC 8707), or null for any.
	 * }
	 *
	 * @return Access_Token|WP_Error Token instance, or error on failure.
	 */
	public static function create( ClientInterface $client, WP_User $user, $meta = [], $client_generation = null, array $args = [] ) {
		if ( ! $user->exists() ) {
			return new WP_Error(
				'oauth2.tokens.access_token.create.no_user',
				__( 'Invalid user to create token for.', 'oauth2' )
			);
		}

		$data = [
			'client'  => $client->get_id(),
			'created' => time(),
			'meta'    => $meta,
		];
		if ( $client instanceof Client && $client->is_cimd() ) {
			$data['client_generation'] = is_string( $client_generation ) ? $client_generation : $client->get_cimd_generation();
		}
		if ( isset( $args['scopes'] ) && is_array( $args['scopes'] ) ) {
			$data['scope'] = array_values( $args['scopes'] );
		}
		if ( isset( $args['expires_in'] ) && is_numeric( $args['expires_in'] ) && (int) $args['expires_in'] > 0 ) {
			$data['expires'] = time() + (int) $args['expires_in'];
		}
		if ( isset( $args['resource'] ) && is_string( $args['resource'] ) ) {
			$data['resource'] = $args['resource'];
		}
		$key      = wp_generate_password( static::KEY_LENGTH, false );
		$meta_key = static::META_PREFIX . $key;

		$result = add_user_meta( $user->ID, wp_slash( $meta_key ), wp_slash( $data ), true );
		if ( ! $result ) {
			return new WP_Error(
				'oauth2.tokens.access_token.create.could_not_create',
				__( 'Unable to create token.', 'oauth2' )
			);
		}

		return new static( $user, $key, $data );
	}

	/**
	 * Creates a new token for a client (no user association).
	 *
	 * @param ClientInterface $client
	 * @param array           $meta
	 * @param array           $args {
	 *     Optional. Extra token data.
	 *
	 *     @type string[]|null $scopes   Scopes to grant, or null for a token that is not limited.
	 *     @type string|null   $resource Resource the token is for (RFC 8707), or null for any.
	 * }
	 *
	 * @return Access_Token|WP_Error Token instance, or error on failure.
	 */
	public static function create_for_client( ClientInterface $client, $meta = [], array $args = [] ) {
		if ( ! $client instanceof Client ) {
			return new WP_Error(
				'oauth2.tokens.access_token.create_for_client.invalid_client',
				__( 'Client credentials tokens require a post-backed Client.', 'oauth2' )
			);
		}

		$ttl  = $client->get_token_ttl();
		$data = [
			'client'  => $client->get_id(),
			'created' => time(),
			'meta'    => $meta,
		];

		if ( null !== $ttl ) {
			$data['expires'] = time() + $ttl;
		}
		if ( isset( $args['scopes'] ) && is_array( $args['scopes'] ) ) {
			$data['scope'] = array_values( $args['scopes'] );
		}
		if ( isset( $args['resource'] ) && is_string( $args['resource'] ) ) {
			$data['resource'] = $args['resource'];
		}
		$key      = wp_generate_password( static::KEY_LENGTH, false );
		$meta_key = static::CLIENT_META_PREFIX . $key;

		// Store token as post meta on the client post
		$result = add_post_meta( $client->get_post_id(), wp_slash( $meta_key ), wp_slash( $data ), true );
		if ( ! $result ) {
			return new WP_Error(
				'oauth2.tokens.access_token.create_for_client.could_not_create',
				__( 'Unable to create client token.', 'oauth2' )
			);
		}

		// Return token with null user
		return new static( null, $key, $data );
	}

	/**
	 * Check if this is a client-only token (no user association).
	 *
	 * @return bool True if this is a client token, false otherwise.
	 */
	public function is_client_token() {
		return null === $this->user;
	}

	/**
	 * Check if the token has expired.
	 *
	 * Tokens without an `expires` timestamp never expire. This includes user
	 * tokens and client tokens issued for clients without a configured TTL.
	 *
	 * @return bool True if the token has expired, false otherwise.
	 */
	public function is_expired() {
		if ( ! isset( $this->value['expires'] ) ) {
			return false;
		}

		return time() >= $this->value['expires'];
	}

	/**
	 * Get expiration timestamp.
	 *
	 * @return int|null Expiration timestamp, or null if no expiration.
	 */
	public function get_expiration_time() {
		return $this->value['expires'] ?? null;
	}

	/**
	 * Check if the token is valid.
	 *
	 * @return bool True if the token is valid, false otherwise.
	 */
	public function is_valid() {
		return ! $this->is_expired();
	}
}
