<?php
/**
 * Tests for resource indicators (RFC 8707).
 *
 * @package WP\OAuth2\Tests
 */

namespace WP\OAuth2\Tests;

require_once __DIR__ . '/class-test-case.php';

use WP\OAuth2\Client;
use WP\OAuth2\Resource_Indicators;
use WP\OAuth2\Tokens\Access_Token;
use WP\OAuth2\Tokens\Authorization_Code as Authorization_Code_Token;
use WP\OAuth2\Types\Authorization_Code;
use WP_REST_Request;
use WP_REST_Response;
use WP_REST_Server;
use WP_User;

use function WP\OAuth2\Authentication\attempt_authentication;

/**
 * Thrown from a 'wp_redirect' filter to capture the redirect and escape before exit().
 */
class Resource_Redirect_Interrupt extends \RuntimeException {}

/**
 * Test cases for binding tokens to a resource.
 */
class Test_Resource_Indicators extends Test_Case {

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

	/**
	 * @var string
	 */
	protected $resource;

	/**
	 * @var string|null
	 */
	protected $request_uri;

	public function set_up() {
		parent::set_up();

		$this->set_permalink_structure( '/%postname%/' );

		global $wp_rest_server;
		$this->server   = new WP_REST_Server();
		$wp_rest_server = $this->server;
		do_action( 'rest_api_init', $this->server );

		$this->client   = $this->create_client();
		$this->user     = $this->factory->user->create_and_get();
		$this->resource    = untrailingslashit( rest_url( 'mcp' ) );
		$this->request_uri = $_SERVER['REQUEST_URI'] ?? null;
		unset( $_SERVER['HTTP_AUTHORIZATION'] );
	}

	public function tear_down() {
		global $wp_rest_server, $oauth2_error;
		$wp_rest_server = null;
		$oauth2_error   = null;
		$_GET           = [];
		$_POST          = [];
		unset( $_SERVER['HTTP_AUTHORIZATION'] );
		if ( null === $this->request_uri ) {
			unset( $_SERVER['REQUEST_URI'] );
		} else {
			$_SERVER['REQUEST_URI'] = $this->request_uri;
		}
		remove_all_filters( 'oauth2.access_token.ttl' );
		remove_all_filters( 'oauth2.resource_indicators.is_valid' );

		parent::tear_down();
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
	 * Exchange an authorization code.
	 *
	 * @param array $code_data Extra data for the code.
	 * @param array $params    Extra token request parameters.
	 * @return WP_REST_Response Response.
	 */
	protected function exchange_code( array $code_data = [], array $params = [] ) {
		$code = Authorization_Code_Token::create( $this->client, $this->user, $code_data );

		return $this->token_request(
			array_merge(
				[
					'grant_type' => 'authorization_code',
					'client_id'  => $this->client->get_id(),
					'code'       => $code->get_code(),
				],
				$params
			)
		);
	}

	/**
	 * Authenticate a request to a path with a token.
	 *
	 * @param Access_Token $token       Token to send.
	 * @param string       $request_uri Request URI.
	 * @param array        $get         Query arguments.
	 * @return mixed Result of attempt_authentication().
	 */
	protected function authenticate_at( Access_Token $token, $request_uri, array $get = [] ) {
		$_SERVER['HTTP_AUTHORIZATION'] = 'Bearer ' . $token->get_key();
		$_SERVER['REQUEST_URI']        = $request_uri;
		$_GET                          = $get;

		return attempt_authentication();
	}

	// -------------------------------------------------------------------------
	// Validation
	// -------------------------------------------------------------------------

	public function test_no_resource_means_no_limit() {
		$this->assertNull( Resource_Indicators\validate( null ) );
		$this->assertNull( Resource_Indicators\validate( '' ) );
	}

	public function test_resource_on_the_site_is_normalised() {
		$url = str_replace( 'http://', 'HTTP://', home_url( '/wp-json/mcp/' ) );

		$this->assertSame( $this->resource, Resource_Indicators\validate( $url ) );
	}

	/**
	 * RFC 8707 section 2: a resource elsewhere, or with a fragment or query, is an `invalid_target` error.
	 *
	 * @link https://datatracker.ietf.org/doc/html/rfc8707#section-2
	 */
	public function test_invalid_resources_are_rejected() {
		$invalid = [
			'https://elsewhere.example/wp-json/mcp',
			$this->resource . '#frag',
			$this->resource . '?a=b',
			'wp-json/mcp',
			'ftp://example.org/wp-json/mcp',
			[ $this->resource ],
		];

		foreach ( $invalid as $resource ) {
			$result = Resource_Indicators\validate( $resource );
			$this->assertWPError( $result );
			$this->assertSame( 'invalid_target', $result->get_error_data()['error'] );
		}
	}

	public function test_filter_can_refuse_a_resource() {
		add_filter( 'oauth2.resource_indicators.is_valid', '__return_false' );

		$this->assertWPError( Resource_Indicators\validate( $this->resource ) );
	}

	public function test_is_within_matches_whole_segments() {
		$this->assertTrue( Resource_Indicators\is_within( $this->resource, $this->resource ) );
		$this->assertTrue( Resource_Indicators\is_within( $this->resource . '/tools', $this->resource ) );
		$this->assertFalse( Resource_Indicators\is_within( $this->resource . 'x', $this->resource ) );
	}

	// -------------------------------------------------------------------------
	// Issuing
	// -------------------------------------------------------------------------

	public function test_authorization_request_stores_the_resource_on_the_code() {
		wp_set_current_user( $this->user->ID );
		$_GET  = [
			'client_id' => $this->client->get_id(),
			'resource'  => $this->resource,
		];
		$_POST = [
			'_wpnonce'  => wp_create_nonce( sprintf( 'oauth2_authorize:%s', $this->client->get_id() ) ),
			'wp-submit' => 'authorize',
		];

		$location = $this->capture_redirect();
		parse_str( wp_parse_url( $location, PHP_URL_QUERY ), $args );

		$this->assertSame( $this->resource, $this->client->get_authorization_code( $args['code'] )->get_resource() );
	}

	public function test_invalid_resource_is_reported_to_the_client() {
		wp_set_current_user( $this->user->ID );
		$_GET = [
			'client_id' => $this->client->get_id(),
			'resource'  => 'https://elsewhere.example/api',
			'state'     => 'xyz',
		];

		$location = $this->capture_redirect();
		parse_str( wp_parse_url( $location, PHP_URL_QUERY ), $args );

		$this->assertStringStartsWith( 'https://example.com/callback', $location );
		$this->assertSame( 'invalid_target', $args['error'] );
		$this->assertSame( 'xyz', $args['state'] );
	}

	/**
	 * Run handle_authorisation() and capture its redirect.
	 *
	 * @return string Redirect location.
	 */
	protected function capture_redirect() {
		$location = null;
		add_filter(
			'wp_redirect',
			function ( $url ) use ( &$location ) {
				$location = $url;
				throw new Resource_Redirect_Interrupt();
			}
		);

		try {
			( new Authorization_Code() )->handle_authorisation();
			$this->fail( 'Expected a redirect back to the client.' );
		} catch ( Resource_Redirect_Interrupt $e ) {
			// Expected.
		}

		return $location;
	}

	public function test_token_carries_the_resource_of_the_code() {
		$data = $this->exchange_code( [ 'resource' => $this->resource ] )->get_data();

		$this->assertSame( $this->resource, Access_Token::get_by_id( $data['access_token'] )->get_resource() );
	}

	/**
	 * RFC 8707 section 2.2: the token request cannot switch to another resource.
	 *
	 * @link https://datatracker.ietf.org/doc/html/rfc8707#section-2.2
	 */
	public function test_token_request_for_another_resource_is_rejected() {
		$response = $this->exchange_code( [ 'resource' => $this->resource ], [ 'resource' => home_url( '/wp-json/wp/v2' ) ] );

		$this->assertSame( 400, $response->get_status() );
		$this->assertSame( 'invalid_target', $response->get_data()['error'] );
	}

	public function test_token_request_can_add_a_resource() {
		$data = $this->exchange_code( [], [ 'resource' => $this->resource ] )->get_data();

		$this->assertSame( $this->resource, Access_Token::get_by_id( $data['access_token'] )->get_resource() );
	}

	public function test_refresh_keeps_the_resource() {
		add_filter(
			'oauth2.access_token.ttl',
			static function () {
				return HOUR_IN_SECONDS;
			}
		);
		$first = $this->exchange_code( [ 'resource' => $this->resource ] )->get_data();

		$refreshed = $this->token_request(
			[
				'grant_type'    => 'refresh_token',
				'client_id'     => $this->client->get_id(),
				'refresh_token' => $first['refresh_token'],
			]
		)->get_data();

		$this->assertSame( $this->resource, Access_Token::get_by_id( $refreshed['access_token'] )->get_resource() );
	}

	public function test_client_credentials_token_can_name_a_resource() {
		$client = $this->create_client( [ 'client_credentials_enabled' => true ] );

		$data = $this->token_request(
			[
				'grant_type'    => 'client_credentials',
				'client_id'     => $client->get_id(),
				'client_secret' => $client->get_secret(),
				'resource'      => $this->resource,
			]
		)->get_data();

		$this->assertSame( $this->resource, Access_Token::get_by_id( $data['access_token'] )->get_resource() );
	}

	// -------------------------------------------------------------------------
	// Enforcing
	// -------------------------------------------------------------------------

	/**
	 * Bind a token to the MCP resource.
	 *
	 * @return Access_Token Token.
	 */
	protected function bound_token() {
		return Access_Token::create( $this->client, $this->user, [], null, [ 'resource' => $this->resource ] );
	}

	/**
	 * Run the pre-dispatch check as if WordPress had resolved a REST route.
	 *
	 * @param string $route REST route WordPress will serve.
	 * @return mixed Result of the rest_authentication_errors filter.
	 */
	protected function check_route_before_dispatch( $route ) {
		global $wp;
		$previous                       = $wp->query_vars['rest_route'] ?? null;
		$wp->query_vars['rest_route'] = $route;

		$result = apply_filters( 'rest_authentication_errors', null );

		$wp->query_vars['rest_route'] = $previous;

		return $result;
	}

	public function test_bound_token_works_on_its_resource() {
		$token = $this->bound_token();
		$path  = wp_parse_url( $this->resource, PHP_URL_PATH );

		$this->assertSame( $this->user->ID, $this->authenticate_at( $token, $path ) );
		$this->assertNotWPError( $this->check_route_before_dispatch( '/mcp' ) );
		$this->assertNotWPError( $this->check_route_before_dispatch( '/mcp/tools' ) );
	}

	public function test_bound_token_is_rejected_on_another_route() {
		global $oauth2_error;
		$this->authenticate_at( $this->bound_token(), wp_parse_url( rest_url( 'wp/v2/users/me' ), PHP_URL_PATH ) );

		$result = $this->check_route_before_dispatch( '/wp/v2/users/me' );

		$this->assertWPError( $result );
		$this->assertSame( 'oauth2.authentication.wrong_resource', $result->get_error_code() );
		$this->assertSame( 401, $result->get_error_data()['status'] );
		$this->assertSame( $result, $oauth2_error, 'The challenge must report invalid_token.' );
	}

	/**
	 * A `rest_route` in the body overrides the path, so the path alone must not decide.
	 */
	public function test_rest_route_in_the_body_cannot_borrow_the_resource_path() {
		$_POST = [ 'rest_route' => '/wp/v2/users/me' ];
		$this->authenticate_at( $this->bound_token(), wp_parse_url( $this->resource, PHP_URL_PATH ) );

		$this->assertWPError( $this->check_route_before_dispatch( '/wp/v2/users/me' ) );
	}

	public function test_rest_route_query_form_is_checked_by_route() {
		$token = $this->bound_token();

		$this->assertSame( $this->user->ID, $this->authenticate_at( $token, '/', [ 'rest_route' => '/mcp' ] ) );
		$this->assertNotWPError( $this->check_route_before_dispatch( '/mcp' ) );
		$this->assertWPError( $this->check_route_before_dispatch( '/wp/v2/users' ) );
	}

	public function test_bound_token_is_rejected_outside_the_rest_api() {
		global $oauth2_error;

		$this->assertNull( $this->authenticate_at( $this->bound_token(), '/wp-admin/' ) );
		$this->assertSame( 'oauth2.authentication.wrong_resource', $oauth2_error->get_error_code() );
	}

	public function test_dot_segments_do_not_escape_the_check() {
		$path = wp_parse_url( $this->resource, PHP_URL_PATH );

		$this->assertNull( $this->authenticate_at( $this->bound_token(), $path . '/../../wp-admin/' ) );
		$this->assertWPError( $this->check_route_before_dispatch( '/mcp/../wp/v2/users' ) );
	}

	public function test_dispatched_routes_are_checked() {
		register_rest_route(
			'test/v1',
			'/ping',
			[
				'methods'             => 'GET',
				'callback'            => '__return_true',
				'permission_callback' => '__return_true',
			]
		);
		register_rest_route(
			'mcp',
			'/ping',
			[
				'methods'             => 'GET',
				'callback'            => '__return_true',
				'permission_callback' => '__return_true',
			]
		);
		$this->authenticate_at( $this->bound_token(), wp_parse_url( $this->resource, PHP_URL_PATH ) );

		$outside = $this->server->dispatch( new WP_REST_Request( 'GET', '/test/v1/ping' ) );
		$inside  = $this->server->dispatch( new WP_REST_Request( 'GET', '/mcp/ping' ) );

		$this->assertSame( 401, $outside->get_status() );
		$this->assertSame( 200, $inside->get_status() );
	}

	public function test_site_root_resource_covers_every_route() {
		$this->resource = untrailingslashit( home_url() );
		$this->authenticate_at( $this->bound_token(), '/', [ 'rest_route' => '/wp/v2/users' ] );

		$this->assertNotWPError( $this->check_route_before_dispatch( '/wp/v2/users' ) );
	}

	public function test_rest_api_on_another_host_is_a_valid_resource() {
		$filter = static function ( $url ) {
			return str_replace( wp_parse_url( home_url(), PHP_URL_HOST ), 'api.example.net', $url );
		};
		add_filter( 'rest_url', $filter );
		$result = Resource_Indicators\validate( 'http://api.example.net/wp-json/mcp' );
		remove_filter( 'rest_url', $filter );

		$this->assertSame( 'http://api.example.net/wp-json/mcp', $result );
	}

	public function test_unbound_token_works_everywhere() {
		$token = Access_Token::create( $this->client, $this->user );

		$this->assertSame( $this->user->ID, $this->authenticate_at( $token, '/wp-admin/' ) );
		$this->assertNotWPError( $this->check_route_before_dispatch( '/wp/v2/users/me' ) );
	}
}
