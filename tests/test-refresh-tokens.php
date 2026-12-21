<?php
/**
 * Tests for access token lifetimes and the refresh_token grant.
 *
 * @package WP\OAuth2\Tests
 */

namespace WP\OAuth2\Tests;

require_once __DIR__ . '/class-test-case.php';

use WP\OAuth2\Client;
use WP\OAuth2\Tokens\Access_Token;
use WP\OAuth2\Tokens\Authorization_Code;
use WP\OAuth2\Tokens\Refresh_Token;
use WP_REST_Request;
use WP_REST_Response;
use WP_REST_Server;
use WP_User;

use function WP\OAuth2\Authentication\attempt_authentication;
use function WP\OAuth2\Well_Known\get_grant_types_supported;

/**
 * Test cases for refresh tokens.
 */
class Test_Refresh_Tokens extends Test_Case {

	/**
	 * @var WP_REST_Server
	 */
	protected $server;

	/**
	 * @var Client
	 */
	protected $client;

	/**
	 * @var WP_User
	 */
	protected $user;

	public function set_up() {
		parent::set_up();

		global $wp_rest_server;
		$this->server   = new WP_REST_Server();
		$wp_rest_server = $this->server;
		do_action( 'rest_api_init', $this->server );

		$this->client = $this->create_client();
		$this->user   = $this->factory->user->create_and_get();
		unset( $_SERVER['HTTP_AUTHORIZATION'] );
	}

	public function tear_down() {
		global $wp_rest_server, $oauth2_error;
		$wp_rest_server = null;
		$oauth2_error   = null;
		unset( $_SERVER['HTTP_AUTHORIZATION'] );
		remove_all_filters( 'oauth2.access_token.ttl' );
		remove_all_filters( 'oauth2.refresh_token.ttl' );
		remove_all_filters( 'oauth2.scopes' );

		parent::tear_down();
	}

	/**
	 * Give access tokens a lifetime, so refresh tokens are issued.
	 */
	protected function enable_expiry() {
		add_filter(
			'oauth2.access_token.ttl',
			static function () {
				return HOUR_IN_SECONDS;
			}
		);
	}

	/**
	 * Dispatch a token request, with the error formatting the endpoint applies.
	 *
	 * @param array $params Body parameters.
	 * @return WP_REST_Response Response.
	 */
	protected function token_request( array $params ) {
		$request = new WP_REST_Request( 'POST', '/oauth2/access_token' );
		$request->set_body_params( $params );

		return apply_filters( 'rest_request_after_callbacks', $this->server->dispatch( $request ), [], $request );
	}

	/**
	 * Exchange a fresh authorization code.
	 *
	 * @param array $code_data Extra data for the code.
	 * @return array Token response data.
	 */
	protected function exchange_code( array $code_data = [] ) {
		$code = Authorization_Code::create( $this->client, $this->user, $code_data );

		return $this->token_request(
			[
				'grant_type' => 'authorization_code',
				'client_id'  => $this->client->get_id(),
				'code'       => $code->get_code(),
			]
		)->get_data();
	}

	/**
	 * Use a refresh token.
	 *
	 * @param string      $refresh_token Refresh token.
	 * @param Client|null $client        Client to send as, the test client if null.
	 * @param array       $extra         Extra body parameters.
	 * @return WP_REST_Response Response.
	 */
	protected function refresh( $refresh_token, ?Client $client = null, array $extra = [] ) {
		$client = $client ? $client : $this->client;

		return $this->token_request(
			array_merge(
				[
					'grant_type'    => 'refresh_token',
					'client_id'     => $client->get_id(),
					'refresh_token' => $refresh_token,
				],
				$extra
			)
		);
	}

	// -------------------------------------------------------------------------
	// Issuing
	// -------------------------------------------------------------------------

	public function test_tokens_do_not_expire_by_default() {
		$data = $this->exchange_code();

		$this->assertArrayNotHasKey( 'expires_in', $data );
		$this->assertArrayNotHasKey( 'refresh_token', $data );
		$this->assertNull( Access_Token::get_by_id( $data['access_token'] )->get_expiration_time() );
	}

	public function test_expiring_token_comes_with_a_refresh_token() {
		$this->enable_expiry();

		$data = $this->exchange_code();

		$this->assertSame( HOUR_IN_SECONDS, $data['expires_in'] );
		$this->assertArrayHasKey( 'refresh_token', $data );
		$this->assertNotNull( Refresh_Token::get_by_id( $data['refresh_token'] ) );
	}

	public function test_metadata_advertises_the_refresh_token_grant() {
		$this->assertContains( 'refresh_token', get_grant_types_supported() );
	}

	// -------------------------------------------------------------------------
	// Refreshing
	// -------------------------------------------------------------------------

	public function test_refresh_issues_a_new_pair_and_revokes_the_old_access_token() {
		$this->enable_expiry();
		$first = $this->exchange_code();

		$response = $this->refresh( $first['refresh_token'] );
		$data     = $response->get_data();

		$this->assertSame( 200, $response->get_status() );
		$this->assertSame( 'bearer', $data['token_type'] );
		$this->assertSame( HOUR_IN_SECONDS, $data['expires_in'] );
		$this->assertNotSame( $first['access_token'], $data['access_token'] );
		$this->assertNotSame( $first['refresh_token'], $data['refresh_token'] );
		$this->assertNull( Access_Token::get_by_id( $first['access_token'] ) );
		$this->assertSame( $this->user->ID, Access_Token::get_by_id( $data['access_token'] )->get_user_id() );
	}

	/**
	 * OAuth 2.1 section 4.3.1: a rotated refresh token cannot be used again.
	 *
	 * @link https://datatracker.ietf.org/doc/html/draft-ietf-oauth-v2-1#section-4.3.1
	 */
	public function test_refresh_token_works_only_once() {
		$this->enable_expiry();
		$first = $this->exchange_code();
		$this->refresh( $first['refresh_token'] );

		$response = $this->refresh( $first['refresh_token'] );

		$this->assertSame( 400, $response->get_status() );
		$this->assertSame( 'invalid_grant', $response->get_data()['error'] );
	}

	public function test_unknown_refresh_token_is_rejected() {
		$response = $this->refresh( 'not-a-real-refresh-token' );

		$this->assertSame( 400, $response->get_status() );
		$this->assertSame( 'invalid_grant', $response->get_data()['error'] );
	}

	public function test_refresh_token_of_another_client_is_rejected() {
		$this->enable_expiry();
		$first = $this->exchange_code();
		$other = $this->create_client( [], 'Other Client' );

		$response = $this->refresh( $first['refresh_token'], $other );

		$this->assertSame( 'invalid_grant', $response->get_data()['error'] );
		$this->assertNotNull( Refresh_Token::get_by_id( $first['refresh_token'] ), 'Another client must not burn the token.' );
	}

	public function test_expired_refresh_token_is_rejected_and_deleted() {
		$this->enable_expiry();
		add_filter(
			'oauth2.refresh_token.ttl',
			static function () {
				return DAY_IN_SECONDS;
			}
		);
		$first   = $this->exchange_code();
		$refresh = Refresh_Token::get_by_id( $first['refresh_token'] );

		$value            = $refresh->get_value();
		$value['expires'] = time() - 1;
		update_user_meta( $this->user->ID, $refresh->get_meta_key(), $value );

		$response = $this->refresh( $first['refresh_token'] );

		$this->assertSame( 'invalid_grant', $response->get_data()['error'] );
		$this->assertNull( Refresh_Token::get_by_id( $first['refresh_token'] ) );
	}

	public function test_refresh_token_in_the_query_string_is_ignored() {
		$this->enable_expiry();
		$first = $this->exchange_code();

		$request = new WP_REST_Request( 'POST', '/oauth2/access_token' );
		$request->set_body_params(
			[
				'grant_type' => 'refresh_token',
				'client_id'  => $this->client->get_id(),
			]
		);
		$request->set_query_params( [ 'refresh_token' => $first['refresh_token'] ] );
		$response = apply_filters( 'rest_request_after_callbacks', $this->server->dispatch( $request ), [], $request );

		$this->assertSame( 400, $response->get_status() );
		$this->assertNotNull( Refresh_Token::get_by_id( $first['refresh_token'] ) );
	}

	public function test_confidential_client_must_authenticate_to_refresh() {
		$this->enable_expiry();
		$this->client = $this->create_client( [ 'type' => 'private' ] );
		$code         = Authorization_Code::create( $this->client, $this->user );
		$first        = $this->token_request(
			[
				'grant_type'    => 'authorization_code',
				'client_id'     => $this->client->get_id(),
				'client_secret' => $this->client->get_secret(),
				'code'          => $code->get_code(),
			]
		)->get_data();

		$without_secret = $this->refresh( $first['refresh_token'] );
		$with_secret    = $this->refresh( $first['refresh_token'], null, [ 'client_secret' => $this->client->get_secret() ] );

		$this->assertSame( 401, $without_secret->get_status() );
		$this->assertSame( 200, $with_secret->get_status() );
	}

	// -------------------------------------------------------------------------
	// Scopes
	// -------------------------------------------------------------------------

	/**
	 * Register two scopes.
	 */
	protected function register_scopes() {
		add_filter(
			'oauth2.scopes',
			static function () {
				return [
					'posts:read'  => 'Read your posts',
					'posts:write' => 'Edit your posts',
				];
			}
		);
	}

	public function test_refresh_keeps_the_granted_scopes() {
		$this->register_scopes();
		$this->enable_expiry();
		$first = $this->exchange_code( [ 'scopes' => [ 'posts:read', 'posts:write' ] ] );

		$data = $this->refresh( $first['refresh_token'] )->get_data();

		$this->assertSame( 'posts:read posts:write', $data['scope'] );
	}

	public function test_refresh_can_narrow_the_scopes() {
		$this->register_scopes();
		$this->enable_expiry();
		$first = $this->exchange_code( [ 'scopes' => [ 'posts:read', 'posts:write' ] ] );

		$data = $this->refresh( $first['refresh_token'], null, [ 'scope' => 'posts:read' ] )->get_data();

		$this->assertSame( 'posts:read', $data['scope'] );
		$this->assertSame( [ 'posts:read' ], Refresh_Token::get_by_id( $data['refresh_token'] )->get_scopes() );
	}

	/**
	 * RFC 6749 section 6: a refresh cannot add scopes the original grant did not have.
	 *
	 * @link https://datatracker.ietf.org/doc/html/rfc6749#section-6
	 */
	public function test_refresh_cannot_widen_the_scopes() {
		$this->register_scopes();
		$this->enable_expiry();
		$first = $this->exchange_code( [ 'scopes' => [ 'posts:read' ] ] );

		$response = $this->refresh( $first['refresh_token'], null, [ 'scope' => 'posts:read posts:write' ] );

		$this->assertSame( 'invalid_scope', $response->get_data()['error'] );
		$this->assertNotNull( Refresh_Token::get_by_id( $first['refresh_token'] ), 'A rejected scope must not burn the token.' );
	}

	// -------------------------------------------------------------------------
	// Storage and revocation
	// -------------------------------------------------------------------------

	public function test_revoking_the_access_token_revokes_its_refresh_token() {
		$this->enable_expiry();
		$first = $this->exchange_code();

		Access_Token::get_by_id( $first['access_token'] )->revoke();

		$this->assertNull( Refresh_Token::get_by_id( $first['refresh_token'] ) );
	}

	public function test_refresh_tokens_are_not_listed_as_access_tokens() {
		$this->enable_expiry();
		$first = $this->exchange_code();

		$keys = array_map(
			static function ( $token ) {
				return $token->get_key();
			},
			Access_Token::get_for_user( $this->user )
		);

		$this->assertSame( [ $first['access_token'] ], $keys );
	}

	public function test_refresh_token_is_not_accepted_as_a_bearer_token() {
		global $oauth2_error;
		$this->enable_expiry();
		$first = $this->exchange_code();

		$_SERVER['HTTP_AUTHORIZATION'] = 'Bearer ' . $first['refresh_token'];
		$result                        = attempt_authentication();

		$this->assertNull( $result );
		$this->assertWPError( $oauth2_error );
	}
}
