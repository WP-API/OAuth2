<?php
/**
 * Tests for scopes.
 *
 * @package WP\OAuth2\Tests
 */

namespace WP\OAuth2\Tests;

require_once __DIR__ . '/class-test-case.php';

use WP\OAuth2\Client;
use WP\OAuth2\Scopes;
use WP\OAuth2\Tokens\Access_Token;
use WP\OAuth2\Tokens\Authorization_Code as Authorization_Code_Token;
use WP\OAuth2\Types\Authorization_Code;
use WP\OAuth2\Types\Implicit;
use WP_REST_Request;
use WP_REST_Response;
use WP_REST_Server;

use function WP\OAuth2\Authentication\add_www_authenticate_header;
use function WP\OAuth2\Authentication\attempt_authentication;
use function WP\OAuth2\Authentication\create_insufficient_scope_error;
use function WP\OAuth2\Authentication\get_authenticated_token;
use function WP\OAuth2\Authentication\token_allows_scope;
use function WP\OAuth2\Well_Known\get_authorization_server_metadata;
use function WP\OAuth2\Well_Known\get_protected_resource_metadata;

/**
 * Thrown from a 'wp_redirect' filter to capture the redirect and escape before exit().
 */
class Scope_Redirect_Interrupt extends \RuntimeException {}

/**
 * Test cases for registering, granting and checking scopes.
 */
class Test_Scopes extends Test_Case {

	/**
	 * @var Client
	 */
	protected $client;

	/**
	 * @var WP_REST_Server
	 */
	protected $server;

	public function set_up() {
		parent::set_up();

		global $wp_rest_server;
		$this->server   = new WP_REST_Server();
		$wp_rest_server = $this->server;
		do_action( 'rest_api_init', $this->server );

		$this->client = $this->create_client();
		unset( $_SERVER['HTTP_AUTHORIZATION'] );
	}

	public function tear_down() {
		global $wp_rest_server, $oauth2_error, $oauth2_token;
		$wp_rest_server = null;
		$oauth2_error   = null;
		$oauth2_token   = null;
		$_GET           = [];
		$_POST          = [];
		unset( $_SERVER['HTTP_AUTHORIZATION'] );
		remove_all_filters( 'oauth2.scopes' );

		parent::tear_down();
	}

	/**
	 * Register the scopes used by these tests.
	 */
	protected function register_scopes() {
		add_filter(
			'oauth2.scopes',
			static function ( $scopes ) {
				$scopes['posts:read']  = 'Read your posts';
				$scopes['posts:write'] = 'Edit your posts';
				return $scopes;
			}
		);
	}

	/**
	 * Run the consent flow and capture the redirect back to the client.
	 *
	 * @param string      $type  Grant type handler class.
	 * @param string|null $scope Requested scope, or null to send none.
	 * @return string Redirect location.
	 */
	protected function authorize( $type, $scope = null ) {
		wp_set_current_user( $this->factory->user->create() );

		$_GET = [
			'client_id' => $this->client->get_id(),
			'state'     => 'xyz',
		];
		if ( null !== $scope ) {
			$_GET['scope'] = $scope;
		}
		$_POST = [
			'_wpnonce'  => wp_create_nonce( sprintf( 'oauth2_authorize:%s', $this->client->get_id() ) ),
			'wp-submit' => 'authorize',
		];

		$location = null;
		add_filter(
			'wp_redirect',
			function ( $url ) use ( &$location ) {
				$location = $url;
				throw new Scope_Redirect_Interrupt();
			}
		);

		try {
			( new $type() )->handle_authorisation();
			$this->fail( 'Expected a redirect back to the client.' );
		} catch ( Scope_Redirect_Interrupt $e ) {
			// Expected.
		} finally {
			$_GET  = [];
			$_POST = [];
		}

		return $location;
	}

	/**
	 * Exchange an authorization code at the token endpoint.
	 *
	 * @param string $code Authorization code.
	 * @return WP_REST_Response Token endpoint response.
	 */
	protected function exchange( $code ) {
		$request = new WP_REST_Request( 'POST', '/oauth2/access_token' );
		$request->set_param( 'grant_type', 'authorization_code' );
		$request->set_param( 'client_id', $this->client->get_id() );
		$request->set_param( 'code', $code );

		return $this->server->dispatch( $request );
	}

	// -------------------------------------------------------------------------
	// Registry and validation
	// -------------------------------------------------------------------------

	public function test_no_scopes_are_registered_by_default() {
		$this->assertSame( [], Scopes\get_registered() );
	}

	public function test_invalid_scope_names_are_dropped() {
		add_filter(
			'oauth2.scopes',
			static function () {
				return [
					'posts:read' => 'Read your posts',
					'has space'  => 'Bad',
					'quo"te'     => 'Bad',
					'back\\'     => 'Bad',
				];
			}
		);

		$this->assertSame( [ 'posts:read' ], Scopes\get_supported() );
	}

	public function test_parse_splits_on_spaces_and_removes_duplicates() {
		$this->assertSame( [ 'a', 'b' ], Scopes\parse( ' a  b a ' ) );
		$this->assertSame( [], Scopes\parse( [ 'a' ] ) );
	}

	public function test_validate_ignores_the_scope_when_none_are_registered() {
		$this->assertNull( Scopes\validate( 'anything at:all' ) );
	}

	public function test_validate_returns_null_when_no_scope_is_requested() {
		$this->register_scopes();

		$this->assertNull( Scopes\validate( null ) );
		$this->assertNull( Scopes\validate( '' ) );
	}

	public function test_validate_returns_the_requested_scopes() {
		$this->register_scopes();

		$this->assertSame( [ 'posts:read' ], Scopes\validate( 'posts:read' ) );
	}

	/**
	 * RFC 6749 section 4.1.2.1: an unknown scope is an `invalid_scope` error.
	 *
	 * @link https://datatracker.ietf.org/doc/html/rfc6749#section-4.1.2.1
	 */
	public function test_validate_rejects_an_unknown_scope() {
		$this->register_scopes();

		$result = Scopes\validate( 'posts:read users:delete' );

		$this->assertWPError( $result );
		$this->assertSame( 'invalid_scope', $result->get_error_data()['error'] );
	}

	// -------------------------------------------------------------------------
	// Authorization code grant
	// -------------------------------------------------------------------------

	public function test_unknown_scope_is_reported_to_the_client() {
		$this->register_scopes();

		$location = $this->authorize( Authorization_Code::class, 'users:delete' );
		parse_str( wp_parse_url( $location, PHP_URL_QUERY ), $args );

		$this->assertStringStartsWith( 'https://example.com/callback', $location );
		$this->assertSame( 'invalid_scope', $args['error'] );
		$this->assertSame( 'xyz', $args['state'] );
		$this->assertArrayNotHasKey( 'code', $args );
	}

	public function test_code_and_token_carry_the_granted_scopes() {
		$this->register_scopes();

		parse_str( wp_parse_url( $this->authorize( Authorization_Code::class, 'posts:read' ), PHP_URL_QUERY ), $args );
		$code = $this->client->get_authorization_code( $args['code'] );

		$this->assertSame( [ 'posts:read' ], $code->get_scopes() );

		$data  = $this->exchange( $args['code'] )->get_data();
		$token = Access_Token::get_by_id( $data['access_token'] );

		$this->assertSame( 'posts:read', $data['scope'] );
		$this->assertSame( [ 'posts:read' ], $token->get_scopes() );
	}

	public function test_token_without_requested_scope_is_not_limited() {
		$this->register_scopes();

		parse_str( wp_parse_url( $this->authorize( Authorization_Code::class ), PHP_URL_QUERY ), $args );
		$data  = $this->exchange( $args['code'] )->get_data();
		$token = Access_Token::get_by_id( $data['access_token'] );

		$this->assertArrayNotHasKey( 'scope', $data );
		$this->assertNull( $token->get_scopes() );
		$this->assertTrue( $token->has_scope( 'posts:write' ) );
	}

	public function test_requested_scope_is_ignored_when_none_are_registered() {
		parse_str( wp_parse_url( $this->authorize( Authorization_Code::class, 'posts:read' ), PHP_URL_QUERY ), $args );
		$data = $this->exchange( $args['code'] )->get_data();

		$this->assertArrayHasKey( 'access_token', $data );
		$this->assertArrayNotHasKey( 'scope', $data );
		$this->assertNull( Access_Token::get_by_id( $data['access_token'] )->get_scopes() );
	}

	public function test_code_without_scopes_has_none() {
		$code = Authorization_Code_Token::create( $this->client, $this->factory->user->create_and_get() );

		$this->assertNull( $code->get_scopes() );
	}

	public function test_requested_scopes_are_listed_on_the_authorization_screen() {
		$this->register_scopes();

		ob_start();
		Scopes\render_requested( [ 'posts:read', 'posts:write' ] );
		$html = ob_get_clean();

		$this->assertStringContainsString( 'Read your posts', $html );
		$this->assertStringContainsString( 'Edit your posts', $html );
	}

	public function test_nothing_is_listed_when_the_token_will_not_be_limited() {
		ob_start();
		Scopes\render_requested( null );

		$this->assertSame( '', ob_get_clean() );
	}

	// -------------------------------------------------------------------------
	// Implicit and client credentials grants
	// -------------------------------------------------------------------------

	public function test_implicit_grant_returns_the_granted_scope() {
		$this->register_scopes();
		// A same-site callback, since the implicit grant redirects with wp_safe_redirect().
		$this->client = $this->create_client( [ 'callback' => home_url( '/callback' ) ] );

		$location = $this->authorize( Implicit::class, 'posts:write' );
		parse_str( (string) wp_parse_url( $location, PHP_URL_FRAGMENT ), $args );

		$this->assertSame( 'posts:write', $args['scope'] );
		$this->assertSame( [ 'posts:write' ], Access_Token::get_by_id( $args['access_token'] )->get_scopes() );
	}

	public function test_client_credentials_grant_accepts_a_scope() {
		$this->register_scopes();
		$client = $this->create_client( [ 'client_credentials_enabled' => true ] );

		$request = new WP_REST_Request( 'POST', '/oauth2/access_token' );
		$request->set_param( 'grant_type', 'client_credentials' );
		$request->set_param( 'client_id', $client->get_id() );
		$request->set_param( 'client_secret', $client->get_secret() );
		$request->set_param( 'scope', 'posts:read' );

		$data = $this->server->dispatch( $request )->get_data();

		$this->assertSame( 'posts:read', $data['scope'] );
		$this->assertSame( [ 'posts:read' ], Access_Token::get_by_id( $data['access_token'] )->get_scopes() );
	}

	public function test_client_credentials_grant_rejects_an_unknown_scope() {
		$this->register_scopes();
		$client = $this->create_client( [ 'client_credentials_enabled' => true ] );

		$request = new WP_REST_Request( 'POST', '/oauth2/access_token' );
		$request->set_param( 'grant_type', 'client_credentials' );
		$request->set_param( 'client_id', $client->get_id() );
		$request->set_param( 'client_secret', $client->get_secret() );
		$request->set_param( 'scope', 'users:delete' );

		$response = apply_filters( 'rest_request_after_callbacks', $this->server->dispatch( $request ), [], $request );

		$this->assertSame( 400, $response->get_status() );
		$this->assertSame( 'invalid_scope', $response->get_data()['error'] );
	}

	// -------------------------------------------------------------------------
	// Checking scopes on resource requests
	// -------------------------------------------------------------------------

	public function test_authenticated_token_is_available_after_authentication() {
		$token = Access_Token::create( $this->client, $this->factory->user->create_and_get(), [], null, [ 'scopes' => [ 'posts:read' ] ] );

		$_SERVER['HTTP_AUTHORIZATION'] = 'Bearer ' . $token->get_key();
		attempt_authentication();

		$this->assertSame( $token->get_key(), get_authenticated_token()->get_key() );
		$this->assertTrue( token_allows_scope( 'posts:read' ) );
		$this->assertFalse( token_allows_scope( 'posts:write' ) );
	}

	public function test_token_without_scopes_allows_every_scope() {
		$token = Access_Token::create( $this->client, $this->factory->user->create_and_get() );

		$_SERVER['HTTP_AUTHORIZATION'] = 'Bearer ' . $token->get_key();
		attempt_authentication();

		$this->assertTrue( token_allows_scope( 'posts:write' ) );
	}

	public function test_requests_without_a_token_are_not_limited() {
		attempt_authentication();

		$this->assertNull( get_authenticated_token() );
		$this->assertTrue( token_allows_scope( 'posts:write' ) );
	}

	public function test_client_credentials_token_is_available_after_authentication() {
		$client = $this->create_client( [ 'client_credentials_enabled' => true ] );
		$token  = Access_Token::create_for_client( $client, [], [ 'scopes' => [ 'posts:read' ] ] );

		$_SERVER['HTTP_AUTHORIZATION'] = 'Bearer ' . $token->get_key();
		attempt_authentication();

		$this->assertFalse( token_allows_scope( 'posts:write' ) );
	}

	/**
	 * RFC 6750 section 3.1: a token without the needed scope gets a 403 with an `insufficient_scope` challenge.
	 *
	 * @link https://datatracker.ietf.org/doc/html/rfc6750#section-3.1
	 */
	public function test_insufficient_scope_error_gets_a_challenge() {
		$response  = rest_convert_error_to_response( create_insufficient_scope_error( [ 'posts:write' ] ) );
		$response  = add_www_authenticate_header( $response );
		$challenge = $response->get_headers()['WWW-Authenticate'];

		$this->assertSame( 403, $response->get_status() );
		$this->assertStringStartsWith( 'Bearer ', $challenge );
		$this->assertStringContainsString( 'error="insufficient_scope"', $challenge );
		$this->assertStringContainsString( 'scope="posts:write"', $challenge );
		$this->assertStringContainsString( 'resource_metadata="', $challenge );
	}

	public function test_other_forbidden_responses_get_no_challenge() {
		$response = add_www_authenticate_header( new WP_REST_Response( [ 'code' => 'rest_forbidden' ], 403 ) );

		$this->assertArrayNotHasKey( 'WWW-Authenticate', $response->get_headers() );
	}

	// -------------------------------------------------------------------------
	// Discovery metadata
	// -------------------------------------------------------------------------

	public function test_metadata_publishes_registered_scopes() {
		$this->register_scopes();

		$this->assertSame( [ 'posts:read', 'posts:write' ], get_authorization_server_metadata()['scopes_supported'] );
		$this->assertSame( [ 'posts:read', 'posts:write' ], get_protected_resource_metadata( '/wp-json' )['scopes_supported'] );
	}

	public function test_metadata_omits_scopes_when_none_are_registered() {
		$this->assertArrayNotHasKey( 'scopes_supported', get_authorization_server_metadata() );
		$this->assertArrayNotHasKey( 'scopes_supported', get_protected_resource_metadata( '/wp-json' ) );
	}
}
