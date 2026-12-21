<?php
/**
 *
 * @package WordPress
 * @subpackage JSON API
 */

namespace WP\OAuth2\Authentication;

use WP_Error;
use WP_Http;
use WP_REST_Response;
use WP_User;
use WP\OAuth2\Endpoints\Token;
use WP\OAuth2\Resource_Indicators;
use WP\OAuth2\Scopes;
use WP\OAuth2\Tokens;
use WP\OAuth2\Well_Known;

/**
 * Get a request header by name, case-insensitively.
 *
 * On certain systems and configurations, the Authorization header will be
 * stripped out by the server or PHP. Typically this is then used to
 * generate `PHP_AUTH_USER`/`PHP_AUTH_PASS` but not passed on. We use
 * `getallheaders` here to try and grab it out instead.
 *
 * @param string $name Header name. Default 'authorization'.
 *
 * @return string|null Header value if set, null otherwise.
 */
function get_authorization_header( $name = 'authorization' ) {
	$server_key = 'HTTP_' . strtoupper( str_replace( '-', '_', $name ) );
	if ( ! empty( $_SERVER[ $server_key ] ) ) {
		return wp_unslash( $_SERVER[ $server_key ] ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
	}

	if ( function_exists( 'getallheaders' ) ) {
		$headers = getallheaders();
		foreach ( $headers as $key => $value ) {
			if ( strtolower( $key ) === strtolower( $name ) ) {
				return $value;
			}
		}
	}

	return null;
}

/**
 * Extracts the token from the authorization header or the current request.
 *
 * @return string|null Token on success, null on failure.
 */
function get_provided_token() {
	/**
	 * Filter the authorization header name used to extract the bearer token.
	 *
	 * Override when the standard Authorization header is consumed by a proxy
	 * (e.g. Imperva HTTP Basic Auth) and the token is forwarded under a
	 * different name such as X-Authorization.
	 *
	 * @param string $name Header name. Default 'authorization'.
	 */
	$header = get_authorization_header( apply_filters( 'oauth2.authentication.authorization_header', 'authorization' ) );
	if ( $header ) {
		$token = get_token_from_bearer_header( $header );
		if ( $token ) {
			return $token;
		}
	}

	$token = get_token_from_request();
	if ( $token ) {
		return $token;
	}

	return null;
}

/**
 * Extracts the token from the given authorization header.
 *
 * @param string $header Authorization header.
 *
 * @return string|null Token on succes, null on failure.
 */
function get_token_from_bearer_header( $header ) {
	if ( is_string( $header ) && preg_match( '/Bearer ([a-zA-Z0-9\-._~\+\/=]+)/', trim( $header ), $matches ) ) {
		return $matches[1];
	}

	return null;
}

/**
 * Extracts the token from the current request.
 *
 * @return string|null Token on succes, null on failure.
 */
function get_token_from_request() {
	if ( empty( $_GET['access_token'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended
		return null;
	}

	$token = $_GET['access_token']; // phpcs:ignore WordPress.Security.NonceVerification.Recommended, WordPress.Security.ValidatedSanitizedInput
	if ( is_string( $token ) ) {
		return $token;
	}

	// Got a token, but it's not valid.
	global $oauth2_error;
	$oauth2_error = create_invalid_token_error( $token );
	return null;
}

/**
 * Try to authenticate if possible.
 *
 * @param WP_User|null $user Existing authenticated user.
 *
 * @return WP_User|int|WP_Error
 */
function attempt_authentication( $user = null ) {
	// Lock against infinite loops when querying the token itself.
	static $is_querying_token = false;
	global $oauth2_error, $oauth2_client_credentials, $oauth2_token;
	$oauth2_error              = null;
	$oauth2_client_credentials = null;
	$oauth2_token              = null;

	if ( ! empty( $user ) || $is_querying_token ) {
		return $user;
	}

	// Were we given a token?
	$token_value = get_provided_token();
	if ( empty( $token_value ) ) {
		// No data provided, pass.
		return $user;
	}

	// Attempt to find the token.
	$is_querying_token = true;
	$token             = Tokens\get_by_id( $token_value );
	if ( empty( $token ) ) {
		$is_querying_token = false;
		$oauth2_error      = create_invalid_token_error( $token_value );
		return $user;
	}

	// Reject expired tokens before any further lookups.
	if ( $token->is_expired() ) {
		$is_querying_token = false;
		$oauth2_error      = new WP_Error(
			'oauth2.authentication.token_expired',
			__( 'Access token has expired.', 'oauth2' ),
			[
				'status' => WP_Http::UNAUTHORIZED,
			]
		);
		return $user;
	}

	$client            = $token->get_client();
	$is_querying_token = false;

	if ( empty( $token ) || empty( $client ) ) {
		$oauth2_error = create_invalid_token_error( $token_value );
		return $user;
	}

	// RFC 8707: a token issued for a resource only works on requests to that resource.
	$resource = $token->get_resource();
	if ( null !== $resource && ! Resource_Indicators\current_request_is_within( $resource ) ) {
		$oauth2_error = Resource_Indicators\wrong_resource();
		return $user;
	}

	// Check if this is a client credentials token (no user)
	if ( $token->is_client_token() ) {
		if ( ! $client->is_client_credentials_enabled() ) {
			$oauth2_error = new WP_Error(
				'oauth2.authentication.client_credentials_disabled',
				__( 'Client credentials authentication is not enabled for this client.', 'oauth2' ),
				[
					'status' => \WP_Http::FORBIDDEN,
				]
			);
			return $user;
		}

		$oauth2_token = $token;

		// Set global variable for client credentials authentication
		$oauth2_client_credentials = [
			'authenticated' => true,
			'client_id'     => $client->get_id(),
			'client'        => $client,
			'token'         => $token,
		];
		// Return 0 to indicate no user but authentication is valid
		return 0;
	}

	// Token found, authenticate as the user.
	$oauth2_token = $token;
	return $token->get_user_id();
}

/**
 * Get the access token the current request was authenticated with.
 *
 * @return Tokens\Access_Token|null Token, or null if the request did not use an access token.
 */
function get_authenticated_token() {
	global $oauth2_token;

	return $oauth2_token instanceof Tokens\Access_Token ? $oauth2_token : null;
}

/**
 * Check whether the current request's access token allows a scope.
 *
 * Requests that did not authenticate with an access token, such as cookie or
 * Application Password requests, are not limited by scopes, so this returns
 * true for them. So do tokens issued without a scope.
 *
 * @param string $scope Scope name.
 * @return bool True if the scope is allowed, false otherwise.
 */
function token_allows_scope( $scope ) {
	$token = get_authenticated_token();

	return null === $token || $token->has_scope( $scope );
}

/**
 * Create the error for a request whose access token lacks a scope.
 *
 * Return it from a REST permission callback. The response gets a
 * `WWW-Authenticate` challenge with `error="insufficient_scope"` and the
 * scopes needed, per RFC 6750 section 3.1.
 *
 * @param string|string[] $scopes Scope or scopes the request needs.
 * @return WP_Error Error with a 403 status.
 */
function create_insufficient_scope_error( $scopes ) {
	$scopes = is_array( $scopes ) ? $scopes : [ $scopes ];

	return new WP_Error(
		'oauth2.insufficient_scope',
		__( 'The access token does not allow this request.', 'oauth2' ),
		[
			'status' => WP_Http::FORBIDDEN,
			'scope'  => Scopes\format( $scopes ),
		]
	);
}

/**
 * Stop core Application Passwords from reading Basic auth on the token endpoint.
 *
 * Clients send their client ID and secret in a Basic header there, which core
 * would otherwise try as a username and application password.
 *
 * Attached to the application_password_is_api_request filter.
 *
 * @param bool $is_api_request Whether Application Passwords may be used on this request.
 * @return bool
 */
function exclude_token_endpoint_from_application_passwords( $is_api_request ) {
	if ( ! $is_api_request || empty( $GLOBALS['wp']->query_vars['rest_route'] ) ) {
		return $is_api_request;
	}

	return Token::ROUTE !== untrailingslashit( $GLOBALS['wp']->query_vars['rest_route'] );
}

/**
 * Report our errors, if we have any.
 *
 * Attached to the rest_authentication_errors filter. Passes through existing
 * errors registered on the filter.
 *
 * @param WP_Error|null Current error, or null.
 *
 * @return WP_Error|null Error if one is set, otherwise null.
 */
function maybe_report_errors( $error = null ) {
	if ( ! empty( $error ) ) {
		return $error;
	}

	global $oauth2_error;
	return $oauth2_error;
}

/**
 * Creates an error object for the given invalid token.
 *
 * @param mixed $token Invalid token.
 *
 * @return WP_Error
 */
function create_invalid_token_error( $token ) {
	return new WP_Error(
		'oauth2.authentication.attempt_authentication.invalid_token',
		__( 'Supplied token is invalid.', 'oauth2' ),
		[
			'status' => \WP_Http::UNAUTHORIZED,
			'token'  => $token,
		]
	);
}

/**
 * Adds a `WWW-Authenticate` challenge to unauthorized REST API responses.
 *
 * Attached to the rest_post_dispatch filter. WordPress answers an anonymous
 * request to a protected route with a 401, whoever registered that route, so
 * this covers the whole REST API rather than this plugin's own endpoints.
 *
 * @param WP_REST_Response $response Response about to be sent.
 * @param mixed            $server   REST server instance.
 * @param mixed            $request  Request being answered.
 *
 * @return WP_REST_Response Response, with a challenge when one applies.
 */
function add_www_authenticate_header( $response, $server = null, $request = null ) {
	if ( ! $response instanceof WP_REST_Response ) {
		return $response;
	}

	if ( \WP_Http::FORBIDDEN === $response->get_status() ) {
		return add_insufficient_scope_header( $response );
	}

	if ( \WP_Http::UNAUTHORIZED !== $response->get_status() ) {
		return $response;
	}

	// This plugin's own endpoints are the authorization server, not a
	// resource it protects.
	if ( $request && strpos( '/' . ltrim( (string) $request->get_route(), '/' ), '/oauth2/' ) === 0 ) {
		return $response;
	}

	$headers = $response->get_headers();

	if ( isset( $headers['WWW-Authenticate'] ) ) {
		return $response;
	}

	$response->header( 'WWW-Authenticate', build_authenticate_challenge() );

	return $response;
}

/**
 * Builds the `WWW-Authenticate` challenge sent with unauthorized responses.
 *
 * The error parameters are only included when a token was supplied and
 * rejected. RFC 6750 section 3 leaves them out when the client sent no
 * credentials at all, since there is nothing yet to report as wrong.
 *
 * @return string Challenge header value.
 */
function build_authenticate_challenge() {
	global $oauth2_error;

	$params = [];

	if ( is_wp_error( $oauth2_error ) && strpos( $oauth2_error->get_error_code(), 'oauth2.authentication.' ) === 0 ) {
		$params['error']             = 'invalid_token';
		$params['error_description'] = $oauth2_error->get_error_message();
	}

	$params['resource_metadata'] = Well_Known\get_protected_resource_metadata_url();

	$challenge = format_challenge( $params );

	/**
	 * Filter the WWW-Authenticate challenge sent with unauthorized REST API responses.
	 *
	 * Also runs for the `insufficient_scope` challenge on 403 responses.
	 *
	 * @param string $challenge Challenge header value.
	 * @param array  $params    Challenge parameters used to build it.
	 */
	return apply_filters( 'oauth2.www_authenticate_challenge', $challenge, $params );
}

/**
 * Adds an `insufficient_scope` challenge to a 403 response caused by a missing scope.
 *
 * @param WP_REST_Response $response Response about to be sent.
 * @return WP_REST_Response Response, with a challenge when one applies.
 */
function add_insufficient_scope_header( WP_REST_Response $response ) {
	$data = $response->get_data();
	if ( ! is_array( $data ) || ! isset( $data['code'] ) || 'oauth2.insufficient_scope' !== $data['code'] ) {
		return $response;
	}

	$headers = $response->get_headers();
	if ( isset( $headers['WWW-Authenticate'] ) ) {
		return $response;
	}

	$params = [
		'error'             => 'insufficient_scope',
		'error_description' => $data['message'] ?? '',
	];

	if ( ! empty( $data['data']['scope'] ) && is_string( $data['data']['scope'] ) ) {
		$params['scope'] = $data['data']['scope'];
	}

	$params['resource_metadata'] = Well_Known\get_protected_resource_metadata_url();

	/** This filter is documented in inc/authentication/namespace.php */
	$challenge = apply_filters( 'oauth2.www_authenticate_challenge', format_challenge( $params ), $params );

	$response->header( 'WWW-Authenticate', $challenge );

	return $response;
}

/**
 * Formats `WWW-Authenticate` parameters as a Bearer challenge.
 *
 * @param array $params Challenge parameters.
 * @return string Challenge header value.
 */
function format_challenge( array $params ) {
	$parts = [];

	foreach ( $params as $key => $value ) {
		$parts[] = sprintf( '%s="%s"', $key, addcslashes( (string) $value, '"\\' ) );
	}

	return 'Bearer ' . implode( ', ', $parts );
}

/**
 * Lets browsers read the `WWW-Authenticate` challenge on cross-origin requests.
 *
 * Without this the header is hidden from JavaScript, so a browser client
 * cannot follow the challenge to the metadata document.
 *
 * @param string[] $headers Headers exposed to CORS requests.
 *
 * @return string[] Headers, including the challenge.
 */
function expose_authenticate_header( $headers ) {
	$headers[] = 'WWW-Authenticate';

	return $headers;
}
