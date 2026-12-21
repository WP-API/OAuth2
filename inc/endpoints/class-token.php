<?php
/**
 *
 * @package WordPress
 * @subpackage JSON API
 */

namespace WP\OAuth2\Endpoints;

use WP_Error;
use WP_Http;
use WP\OAuth2;
use WP\OAuth2\Resource_Indicators;
use WP\OAuth2\Scopes;
use WP_REST_Request;
use WP_REST_Response;

/**
 * Token endpoint handler.
 */
class Token {
	const ROUTE = '/oauth2/access_token';

	/**
	 * RFC 6749 section 5.2 error codes for the errors this endpoint returns.
	 */
	const OAUTH_ERRORS = [
		'rest_missing_callback_param'            => 'invalid_request',
		'rest_invalid_param'                     => 'invalid_request',
		'oauth2.endpoints.token.invalid_request' => 'invalid_request',
		'oauth2.endpoints.token.exchange_token.invalid_client' => 'invalid_client',
		'oauth2.endpoints.token.invalid_client'  => 'invalid_client',
		'oauth2.client.check_authorization_code.invalid_code' => 'invalid_grant',
		'oauth2.tokens.authorization_code.validate.expired' => 'invalid_grant',
		'oauth2.tokens.authorization_code.get_user.invalid_data' => 'invalid_grant',
	];

	public function register_hooks() {
		add_filter( 'rest_request_after_callbacks', [ $this, 'format_error_response' ], 10, 3 );
	}

	public function register_routes() {
		register_rest_route(
			'oauth2',
			'/access_token',
			[
				'methods'             => 'POST',
				'callback'            => [ $this, 'exchange_token' ],
				'permission_callback' => '__return_true',
				'args'                => [
					'grant_type'    => [
						'required'          => true,
						'type'              => 'string',
						'validate_callback' => [ $this, 'validate_grant_type' ],
					],
					'client_id'     => [
						'required'          => false,
						'type'              => 'string',
						'validate_callback' => 'rest_validate_request_arg',
					],
					'code'          => [
						'required'          => false,
						'type'              => 'string',
						'validate_callback' => 'rest_validate_request_arg',
					],
					'client_secret' => [
						'required'          => false,
						'type'              => 'string',
						'validate_callback' => 'rest_validate_request_arg',
					],
					'code_verifier' => [
						'required'          => false,
						'type'              => 'string',
						'validate_callback' => 'rest_validate_request_arg',
					],
					'scope'         => [
						'required'          => false,
						'type'              => 'string',
						'validate_callback' => 'rest_validate_request_arg',
					],
					'refresh_token' => [
						'required'          => false,
						'type'              => 'string',
						'validate_callback' => 'rest_validate_request_arg',
					],
					'resource'      => [
						'required'          => false,
						'type'              => 'string',
						'validate_callback' => 'rest_validate_request_arg',
					],
				],
			]
		);
	}

	/**
	 * Add the RFC 6749 section 5.2 error fields to a token endpoint error.
	 *
	 * The WordPress `code`, `message` and `data` fields are kept alongside
	 * `error` and `error_description`.
	 *
	 * @param WP_REST_Response|WP_Error|mixed $response Result of the request.
	 * @param array                           $handler Route handler.
	 * @param WP_REST_Request                 $request Request object.
	 * @return WP_REST_Response|mixed Formatted error response, or the original response.
	 */
	public function format_error_response( $response, $handler, $request ) {
		if ( ! is_wp_error( $response ) || ! $request instanceof WP_REST_Request || static::ROUTE !== $request->get_route() ) {
			return $response;
		}

		$error      = $this->get_oauth_error( $response );
		$error_data = $response->get_error_data();
		$status     = is_array( $error_data ) && isset( $error_data['status'] ) ? (int) $error_data['status'] : WP_Http::INTERNAL_SERVER_ERROR;

		if ( 'server_error' === $error ) {
			$status = WP_Http::INTERNAL_SERVER_ERROR;
		} elseif ( ! ( 'invalid_client' === $error && WP_Http::UNAUTHORIZED === $status ) ) {
			$status = WP_Http::BAD_REQUEST;
		}

		$formatted = rest_convert_error_to_response( $response );
		$data      = $formatted->get_data();

		$data['error']             = $error;
		$data['error_description'] = $response->get_error_message();

		$formatted->set_data( $data );
		$formatted->set_status( $status );

		if ( WP_Http::UNAUTHORIZED === $status ) {
			$formatted->header( 'WWW-Authenticate', 'Basic realm="oauth2"' );
		}

		return $formatted;
	}

	/**
	 * Get the RFC 6749 section 5.2 error code for an error.
	 *
	 * An `error` key in the error data wins over the built-in map. Unknown
	 * errors become `invalid_request` if they carry a 4xx status, or
	 * `server_error` otherwise.
	 *
	 * @param WP_Error $error Error returned by the endpoint.
	 * @return string OAuth error code.
	 */
	protected function get_oauth_error( WP_Error $error ) {
		$data = $error->get_error_data();
		if ( is_array( $data ) && ! empty( $data['error'] ) && is_string( $data['error'] ) ) {
			return $data['error'];
		}

		$code = $error->get_error_code();
		if ( 'rest_invalid_param' === $code && isset( $data['params']['grant_type'] ) ) {
			return 'unsupported_grant_type';
		}

		if ( isset( static::OAUTH_ERRORS[ $code ] ) ) {
			return static::OAUTH_ERRORS[ $code ];
		}

		$status = is_array( $data ) && isset( $data['status'] ) ? (int) $data['status'] : WP_Http::INTERNAL_SERVER_ERROR;

		return $status >= 400 && $status < 500 ? 'invalid_request' : 'server_error';
	}

	/**
	 * Validates the given grant type.
	 *
	 * @param string $type Grant type.
	 *
	 * @return bool Whether or not the grant type is valid.
	 */
	public function validate_grant_type( $type ) {
		return in_array( $type, [ 'authorization_code', 'client_credentials', 'refresh_token' ], true );
	}

	/**
	 * Validates the token given in the request, and issues a new token for the user.
	 *
	 * @param WP_REST_Request $request Request object.
	 *
	 * @return array|WP_Error Token data on success, or error on failure.
	 */
	public function exchange_token( WP_REST_Request $request ) {
		if ( 'client_credentials' === $request['grant_type'] ) {
			return $this->handle_client_credentials( $request );
		}

		$grant_param = 'refresh_token' === $request['grant_type'] ? 'refresh_token' : 'code';

		$client = $this->authenticate_client( $request, $grant_param );
		if ( is_wp_error( $client ) ) {
			return $client;
		}

		if ( 'refresh_token' === $request['grant_type'] ) {
			return $this->handle_refresh_token( $request, $client );
		}

		$auth_code = $client->get_authorization_code( $request['code'] );
		if ( is_wp_error( $auth_code ) ) {
			return $auth_code;
		}

		$generation = $auth_code->get_client_generation();
		$scopes     = $auth_code->get_scopes();

		$resource = $this->resolve_resource( $auth_code->get_resource(), $request->get_param( 'resource' ) );
		if ( is_wp_error( $resource ) ) {
			return $resource;
		}

		// Read from the body only, not get_param(), which also reads $_GET on a
		// POST route — a verifier belongs in the body, not the URL, since a URL
		// is far more likely to end up in access logs or a Referer header.
		$body_params   = $request->get_body_params();
		$json_params   = (array) $request->get_json_params();
		$code_verifier = $body_params['code_verifier'] ?? $json_params['code_verifier'] ?? null;

		$is_valid = $auth_code->validate( $code_verifier );
		if ( is_wp_error( $is_valid ) ) {
			// Invalid request, but code itself exists, so we should delete
			// (and silently ignore errors).
			$auth_code->delete();

			return $is_valid;
		}

		// Looks valid, delete the code and issue a token.
		$user = $auth_code->get_user();
		if ( is_wp_error( $user ) ) {
			return $user;
		}

		$did_delete = $auth_code->delete();
		if ( is_wp_error( $did_delete ) ) {
			return $did_delete;
		}

		// Stamp the token with the generation the code was issued under, so a rotation since the code was loaded leaves a dead token.
		$token = $client->issue_token(
			$user,
			[],
			'' !== $generation ? $generation : null,
			[
				'scopes'     => $scopes,
				'expires_in' => $this->get_access_token_ttl( $client ),
				'resource'   => $resource,
			]
		);
		if ( is_wp_error( $token ) ) {
			return $token;
		}

		return $this->get_token_response( $token, $this->maybe_issue_refresh_token( $client, $user, $token ) );
	}

	/**
	 * Handle the refresh_token grant.
	 *
	 * The refresh token is used up, the access token issued with it is
	 * revoked, and a new pair is issued with the same scopes, or fewer if the
	 * client asks for fewer.
	 *
	 * @param WP_REST_Request        $request Request object.
	 * @param OAuth2\ClientInterface $client  Authenticated client.
	 *
	 * @return array|WP_Error Token data on success, or error on failure.
	 */
	protected function handle_refresh_token( WP_REST_Request $request, $client ) {
		// Read from the body only, as with the code verifier: a token in the URL ends up in logs.
		$body_params = $request->get_body_params();
		$json_params = (array) $request->get_json_params();
		$value       = $body_params['refresh_token'] ?? $json_params['refresh_token'] ?? null;
		if ( ! is_string( $value ) || '' === $value ) {
			return new WP_Error(
				'oauth2.endpoints.token.refresh_token.not_in_body',
				__( 'Send the refresh token in the request body.', 'oauth2' ),
				[ 'status' => WP_Http::BAD_REQUEST ]
			);
		}

		$refresh = OAuth2\Tokens\Refresh_Token::get_by_id( $value );
		if ( ! $refresh ) {
			return $this->invalid_refresh_token();
		}

		if ( $refresh->is_expired() ) {
			$refresh->claim();
			return $this->invalid_refresh_token();
		}

		$token_client = $refresh->get_client();
		if ( ! $token_client || ! $client instanceof OAuth2\Client || $token_client->get_id() !== $client->get_id() ) {
			return $this->invalid_refresh_token();
		}

		$scopes = $this->get_refreshed_scopes( $refresh, $request->get_param( 'scope' ) );
		if ( is_wp_error( $scopes ) ) {
			return $scopes;
		}

		$resource = $this->resolve_resource( $refresh->get_resource(), $request->get_param( 'resource' ) );
		if ( is_wp_error( $resource ) ) {
			return $resource;
		}

		// Only one request can use the token, however many arrive at once.
		$user = $refresh->get_user();
		if ( ! $refresh->claim() ) {
			return $this->invalid_refresh_token();
		}

		$previous = OAuth2\Tokens\Access_Token::get_by_id( $refresh->get_access_token_key() );
		if ( $previous && $previous->get_user_id() === $user->ID ) {
			$previous->revoke();
		}

		$token = $client->issue_token(
			$user,
			[],
			null,
			[
				'scopes'     => $scopes,
				'expires_in' => $this->get_access_token_ttl( $client ),
				'resource'   => $resource,
			]
		);
		if ( is_wp_error( $token ) ) {
			return $token;
		}

		$new_refresh = OAuth2\Tokens\Refresh_Token::create( $client, $user, $token );
		if ( is_wp_error( $new_refresh ) ) {
			return $new_refresh;
		}

		return $this->get_token_response( $token, $new_refresh );
	}

	/**
	 * Work out the scopes for a refreshed token.
	 *
	 * RFC 6749 section 6: the client may ask for the same scopes or fewer,
	 * but never more than the refresh token was granted.
	 *
	 * @param OAuth2\Tokens\Refresh_Token $refresh Refresh token being used.
	 * @param mixed                        $scope   Requested `scope` parameter, if any.
	 *
	 * @return string[]|null|WP_Error Scopes to grant, null for a token that is not limited, or an error.
	 */
	protected function get_refreshed_scopes( OAuth2\Tokens\Refresh_Token $refresh, $scope ) {
		$granted   = $refresh->get_scopes();
		$requested = Scopes\parse( $scope );
		if ( empty( $requested ) ) {
			return $granted;
		}

		// A token that was not limited may narrow to any registered scope.
		$allowed = null === $granted ? Scopes\get_supported() : $granted;
		if ( null === $granted && empty( $allowed ) ) {
			return null;
		}

		$extra = array_diff( $requested, $allowed );
		if ( ! empty( $extra ) ) {
			return new WP_Error(
				'oauth2.endpoints.token.refresh_token.invalid_scope',
				/* translators: %s: space-separated list of scopes */
				sprintf( __( 'The refresh token was not granted: %s', 'oauth2' ), Scopes\format( $extra ) ),
				[
					'status' => WP_Http::BAD_REQUEST,
					'error'  => 'invalid_scope',
				]
			);
		}

		return $requested;
	}

	/**
	 * Work out the resource for a token from the grant and the token request.
	 *
	 * RFC 8707 section 2.2: the token request may name a resource. It must be
	 * the one the grant was issued for, or, for a grant without one, any
	 * valid resource, which then limits the token.
	 *
	 * @param string|null $granted   Resource of the code or refresh token, if any.
	 * @param mixed       $requested Requested `resource` parameter, if any.
	 *
	 * @return string|null|WP_Error Resource for the token, null for a token that is not limited, or an error.
	 */
	protected function resolve_resource( $granted, $requested ) {
		$requested = Resource_Indicators\validate( $requested );
		if ( is_wp_error( $requested ) ) {
			return $requested;
		}

		if ( null === $requested ) {
			return $granted;
		}

		if ( null !== $granted && $requested !== $granted ) {
			return Resource_Indicators\invalid_target();
		}

		return $requested;
	}

	/**
	 * Get the lifetime for access tokens from the authorization_code and refresh_token grants.
	 *
	 * @param OAuth2\ClientInterface $client Client the token is issued to.
	 *
	 * @return int|null Lifetime in seconds, or null for tokens that do not expire.
	 */
	protected function get_access_token_ttl( $client ) {
		/**
		 * Filter the lifetime of access tokens issued by the authorization_code and refresh_token grants.
		 *
		 * Tokens that expire are issued with a refresh token, which the client
		 * exchanges for a new pair. Tokens from the implicit grant and personal
		 * tokens are not affected.
		 *
		 * @param int|null               $ttl    Lifetime in seconds, or null for tokens that do not expire. Default null.
		 * @param OAuth2\ClientInterface $client Client the token is issued to.
		 */
		$ttl = apply_filters( 'oauth2.access_token.ttl', null, $client );

		return is_numeric( $ttl ) && (int) $ttl > 0 ? (int) $ttl : null;
	}

	/**
	 * Issue a refresh token with an access token, if it expires.
	 *
	 * A token that never expires has nothing to refresh.
	 *
	 * @param OAuth2\ClientInterface      $client Client the tokens are issued to.
	 * @param \WP_User                    $user   User the tokens act for.
	 * @param OAuth2\Tokens\Access_Token $token  Access token just issued.
	 *
	 * @return OAuth2\Tokens\Refresh_Token|null Refresh token, or null if none was issued.
	 */
	protected function maybe_issue_refresh_token( $client, $user, OAuth2\Tokens\Access_Token $token ) {
		if ( ! $client instanceof OAuth2\Client || null === $token->get_expiration_time() ) {
			return null;
		}

		$refresh = OAuth2\Tokens\Refresh_Token::create( $client, $user, $token );

		return is_wp_error( $refresh ) ? null : $refresh;
	}

	/**
	 * Build the error for a refresh token that cannot be used.
	 *
	 * Unknown, expired, used and other clients' tokens all get the same
	 * answer, so the response does not reveal which tokens exist.
	 *
	 * @return WP_Error Invalid grant error.
	 */
	private function invalid_refresh_token() {
		return new WP_Error(
			'oauth2.endpoints.token.refresh_token.invalid_grant',
			__( 'The refresh token is invalid, expired or already used.', 'oauth2' ),
			[
				'status' => WP_Http::BAD_REQUEST,
				'error'  => 'invalid_grant',
			]
		);
	}

	/**
	 * Authenticate the client for the authorization_code and refresh_token grants.
	 *
	 * @param WP_REST_Request $request     Request object.
	 * @param string          $grant_param Grant parameter that must be present, `code` or `refresh_token`.
	 *
	 * @return OAuth2\ClientInterface|WP_Error Authenticated client, or error on failure.
	 */
	protected function authenticate_client( WP_REST_Request $request, $grant_param ) {
		// RFC 6749 section 2.3.1: a client may authenticate with HTTP Basic
		// instead of body parameters. Body parameters take precedence.
		$basic = $this->get_basic_auth_credentials( $request );
		if ( false === $basic ) {
			return $this->client_authentication_failed();
		}
		if ( null !== $basic ) {
			if ( $this->is_param_empty( $request, 'client_id' ) ) {
				$request->set_param( 'client_id', $basic[0] );
			}

			// Only accept the header secret for the client it names, so a body
			// client_id can still be paired with a Basic secret.
			if ( $this->is_param_empty( $request, 'client_secret' ) && $basic[0] === $request->get_param( 'client_id' ) ) {
				$request->set_param( 'client_secret', $basic[1] );
			}
		}

		// The authorization_code grant requires `client_id` and `code`, and
		// the refresh_token grant `client_id` and `refresh_token`. These are
		// declared optional at the schema level so they don't apply to
		// client_credentials, so validate presence here. The error shape
		// matches what WP REST API would produce at the schema layer.
		$missing = [];
		foreach ( [ 'client_id', $grant_param ] as $required_param ) {
			if ( $this->is_param_empty( $request, $required_param ) ) {
				$missing[] = $required_param;
			}
		}
		if ( ! empty( $missing ) ) {
			return new WP_Error(
				'rest_missing_callback_param',
				/* translators: %s: comma-separated list of missing parameter names. */
				sprintf( __( 'Missing parameter(s): %s', 'oauth2' ), implode( ', ', $missing ) ),
				[
					'status' => WP_Http::BAD_REQUEST,
					'params' => $missing,
				]
			);
		}

		$client = OAuth2\get_client( $request['client_id'] );
		if ( empty( $client ) && null !== $basic ) {
			return $this->client_authentication_failed();
		}
		if ( empty( $client ) ) {
			return new WP_Error(
				'oauth2.endpoints.token.exchange_token.invalid_client',
				/* translators: %s: client ID */
				sprintf( __( 'Client ID %s is invalid.', 'oauth2' ), $request['client_id'] ),
				[
					'status'    => WP_Http::BAD_REQUEST,
					'client_id' => $request['client_id'],
				]
			);
		}

		// A client ID metadata document client uses the none authentication
		// method, so a secret from the request cannot authenticate it.
		if ( $client instanceof OAuth2\Client && $client->is_cimd() ) {
			$supplied_secret = ! $this->is_param_empty( $request, 'client_secret' ) || ( null !== $basic && '' !== $basic[1] );
			if ( $supplied_secret ) {
				return $this->client_authentication_failed();
			}
		}

		// RFC 6749 section 4.1.3: the server must authenticate the client when
		// the client is confidential. Public clients have no secret to check.
		if ( $client->requires_secret() ) {
			$client_secret = (string) $request->get_param( 'client_secret' );
			if ( '' === $client_secret || ! $client->check_secret( $client_secret ) ) {
				return $this->client_authentication_failed();
			}
		}

		return $client;
	}

	/**
	 * Build the successful token response for an access token.
	 *
	 * @param OAuth2\Tokens\Access_Token       $token   Issued token.
	 * @param OAuth2\Tokens\Refresh_Token|null $refresh Refresh token issued with it, if any.
	 * @return array Token response, per RFC 6749 section 5.1.
	 */
	protected function get_token_response( OAuth2\Tokens\Access_Token $token, ?OAuth2\Tokens\Refresh_Token $refresh = null ) {
		$data = [
			'access_token' => $token->get_key(),
			'token_type'   => 'bearer',
		];

		$expires = $token->get_expiration_time();
		if ( null !== $expires ) {
			$data['expires_in'] = $expires - time();
		}

		if ( $refresh ) {
			$data['refresh_token'] = $refresh->get_key();
		}

		$scopes = $token->get_scopes();
		if ( null !== $scopes ) {
			$data['scope'] = Scopes\format( $scopes );
		}

		return $data;
	}

	/**
	 * Handle client credentials grant type.
	 *
	 * @param WP_REST_Request $request Request object.
	 * @return array|WP_Error Token data on success, or error on failure.
	 */
	private function handle_client_credentials( WP_REST_Request $request ) {
		$credentials = $this->extract_client_credentials( $request );
		if ( is_wp_error( $credentials ) ) {
			return $credentials;
		}

		list( $client_id, $client_secret ) = $credentials;

		// Collapse "client not found", "wrong secret", and "grant disabled"
		// into a single failure path. Distinguishing them in the response
		// would let an attacker confirm a valid client_id/secret pair even
		// when the grant happens to be disabled.
		$client   = OAuth2\get_client( $client_id );
		$creds_ok = $client && $client->check_secret( $client_secret );
		$grant_ok = $client && $client->is_client_credentials_enabled();

		if ( ! $creds_ok || ! $grant_ok ) {
			return $this->client_authentication_failed();
		}

		$scopes = Scopes\validate( $request->get_param( 'scope' ) );
		if ( is_wp_error( $scopes ) ) {
			return $scopes;
		}

		$resource = Resource_Indicators\validate( $request->get_param( 'resource' ) );
		if ( is_wp_error( $resource ) ) {
			return $resource;
		}

		$token = OAuth2\Tokens\Access_Token::create_for_client(
			$client,
			[],
			[
				'scopes'   => $scopes,
				'resource' => $resource,
			]
		);
		if ( is_wp_error( $token ) ) {
			return $token;
		}

		return $this->get_token_response( $token );
	}

	/**
	 * Extract client credentials from Authorization header or request body.
	 *
	 * @param WP_REST_Request $request Request object.
	 * @return array|WP_Error Array with client_id and client_secret, or error.
	 */
	private function extract_client_credentials( WP_REST_Request $request ) {
		// Try from request body first (avoids conflict with proxy/HTTP basic auth headers)
		$client_id     = $request->get_param( 'client_id' );
		$client_secret = $request->get_param( 'client_secret' );

		if ( ! empty( $client_id ) && ! empty( $client_secret ) ) {
			return [ $client_id, $client_secret ];
		}

		// Fall back to Basic authentication from Authorization header
		$basic = $this->get_basic_auth_credentials( $request );
		if ( false === $basic ) {
			return $this->client_authentication_failed();
		}
		if ( null !== $basic ) {
			return $basic;
		}

		return new WP_Error(
			'oauth2.endpoints.token.invalid_request',
			__( 'Client credentials not provided.', 'oauth2' ),
			[ 'status' => WP_Http::BAD_REQUEST ]
		);
	}

	/**
	 * Check whether a request parameter is missing or empty.
	 *
	 * @param WP_REST_Request $request Request object.
	 * @param string          $param   Parameter name.
	 *
	 * @return bool True if the parameter has no usable value.
	 */
	private function is_param_empty( WP_REST_Request $request, $param ) {
		$value = $request->get_param( $param );

		return null === $value || '' === $value;
	}

	/**
	 * Build the error for a failed client authentication.
	 *
	 * The reason is never given: telling "unknown client" apart from "wrong
	 * secret" would confirm a valid client ID and secret pair.
	 *
	 * @return WP_Error Client authentication error.
	 */
	private function client_authentication_failed() {
		return new WP_Error(
			'oauth2.endpoints.token.invalid_client',
			__( 'Client authentication failed.', 'oauth2' ),
			[ 'status' => WP_Http::UNAUTHORIZED ]
		);
	}

	/**
	 * Check whether the request carries an HTTP Basic Authorization header.
	 *
	 * @param WP_REST_Request $request Request object.
	 *
	 * @return bool True if a Basic header is present.
	 */
	private function has_basic_auth_header( WP_REST_Request $request ) {
		$auth_header = $request->get_header( 'authorization' );

		return ! empty( $auth_header ) && stripos( $auth_header, 'Basic ' ) === 0;
	}

	/**
	 * Read client credentials from an HTTP Basic Authorization header.
	 *
	 * @param WP_REST_Request $request Request object.
	 * @return array|false|null Array with client_id and client_secret, false if the
	 *                          header is malformed, or null if there is no Basic header.
	 */
	private function get_basic_auth_credentials( WP_REST_Request $request ) {
		if ( ! $this->has_basic_auth_header( $request ) ) {
			return null;
		}

		$encoded = substr( $request->get_header( 'authorization' ), 6 );
		$decoded = base64_decode( $encoded, true );

		if ( false === $decoded ) {
			return false;
		}

		$parts = explode( ':', $decoded, 2 );
		if ( count( $parts ) !== 2 ) {
			return false;
		}

		// RFC 6749 section 2.3.1: both values are form-encoded before they go
		// into the header, so decode them on the way back out.
		return [ urldecode( trim( $parts[0] ) ), urldecode( trim( $parts[1] ) ) ];
	}
}
