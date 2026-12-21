<?php
/**
 * Resource indicators (RFC 8707).
 *
 * A client can name the resource it wants a token for with the `resource`
 * parameter. The token is then only accepted on requests to that resource,
 * so a token issued for one API cannot be replayed against the rest of the
 * site.
 *
 * @package WordPress
 * @subpackage JSON API
 */

namespace WP\OAuth2\Resource_Indicators;

use WP_Error;
use WP_Http;

/**
 * Validates a requested `resource` parameter.
 *
 * A resource must be an absolute URL on this site, with no query or
 * fragment, per RFC 8707 section 2.
 *
 * @param mixed $resource_url Value of the `resource` parameter, or null if it was not sent.
 * @return string|null|WP_Error Normalised resource URL, null if none was requested, or an error.
 */
function validate( $resource_url ) {
	if ( null === $resource_url || '' === $resource_url ) {
		return null;
	}

	$normalized = is_string( $resource_url ) ? normalize( $resource_url ) : null;
	if ( null === $normalized || ! is_on_site( $normalized ) ) {
		return invalid_target();
	}

	/**
	 * Filter whether a resource can be requested.
	 *
	 * By default any URL on the site can be. Return false to refuse one,
	 * for example to only issue tokens for specific REST namespaces.
	 *
	 * @param bool   $is_valid     Whether the resource can be requested.
	 * @param string $resource_url Normalised resource URL.
	 */
	if ( ! apply_filters( 'oauth2.resource_indicators.is_valid', true, $normalized ) ) {
		return invalid_target();
	}

	return $normalized;
}

/**
 * Normalises a resource URL for comparison.
 *
 * Lower-cases the scheme and host, drops a default port and a trailing
 * slash. URLs with a query, a fragment or user info are refused.
 *
 * @param string $resource_url Resource URL.
 * @return string|null Normalised URL, or null if it is not a valid resource URL.
 */
function normalize( $resource_url ) {
	$parts = wp_parse_url( $resource_url );
	if ( ! is_array( $parts ) || empty( $parts['scheme'] ) || empty( $parts['host'] ) ) {
		return null;
	}

	if ( isset( $parts['query'] ) || isset( $parts['fragment'] ) || isset( $parts['user'] ) || isset( $parts['pass'] ) ) {
		return null;
	}

	$scheme = strtolower( $parts['scheme'] );
	if ( ! in_array( $scheme, [ 'http', 'https' ], true ) ) {
		return null;
	}

	$origin = $scheme . '://' . strtolower( $parts['host'] );
	if ( isset( $parts['port'] ) && ! ( ( 'https' === $scheme && 443 === $parts['port'] ) || ( 'http' === $scheme && 80 === $parts['port'] ) ) ) {
		$origin .= ':' . $parts['port'];
	}

	return $origin . untrailingslashit( $parts['path'] ?? '' );
}

/**
 * Checks whether a normalised URL is on the current site.
 *
 * The site URL is checked, and the REST API URL too, for sites that serve
 * the REST API from another host.
 *
 * @param string $resource_url Normalised resource URL.
 * @return bool True if the URL is the site URL, the REST API URL, or below either.
 */
function is_on_site( $resource_url ) {
	return is_within( $resource_url, normalize( home_url() ) ) || is_within( $resource_url, normalize( untrailingslashit( rest_url() ) ) );
}

/**
 * Checks whether a URL is a resource or below it.
 *
 * Matches whole path segments, so `/wp-json/mcp` covers `/wp-json/mcp/tools`
 * but not `/wp-json/mcpx`.
 *
 * @param string|null $url          Normalised URL to check.
 * @param string|null $resource_url Normalised resource URL.
 * @return bool True if the URL is within the resource.
 */
function is_within( $url, $resource_url ) {
	if ( ! is_string( $url ) || ! is_string( $resource_url ) || '' === $resource_url ) {
		return false;
	}

	return $url === $resource_url || strpos( $url, $resource_url . '/' ) === 0;
}

/**
 * Gets the URL of a REST route, for matching against a resource.
 *
 * With plain permalinks the REST API has no path of its own, so a route is
 * placed under the site URL as if pretty permalinks were on. The only
 * resource such a site advertises is its root, which covers it either way.
 *
 * @param string $route REST route, e.g. `/wp/v2/posts`.
 * @return string|null Normalised URL, or null if it cannot be built.
 */
function get_route_url( $route ) {
	$route = '/' . ltrim( (string) $route, '/' );
	$url   = normalize( rest_url( $route ) );
	if ( null === $url ) {
		$url = normalize( home_url( rest_get_url_prefix() . $route ) );
	}

	return null === $url ? null : collapse_path( $url );
}

/**
 * Checks whether the current request will be handled by the REST API.
 *
 * REST requests are checked against their route when they are dispatched,
 * since the route is only known then: a `rest_route` value in the request
 * body or query string overrides the path.
 *
 * @return bool True for a REST API request.
 */
function is_rest_request() {
	// phpcs:ignore WordPress.Security.NonceVerification -- Only checks whether the argument is present.
	if ( isset( $_GET['rest_route'] ) || isset( $_POST['rest_route'] ) ) {
		return true;
	}

	$url = get_current_request_url();

	return null !== $url && is_within( $url, normalize( home_url( rest_get_url_prefix() ) ) );
}

/**
 * Gets the URL of the current request, for matching against a resource.
 *
 * The origin comes from the site URL, not the Host header.
 *
 * @return string|null Normalised request URL, or null outside a web request.
 */
function get_current_request_url() {
	if ( ! isset( $_SERVER['REQUEST_URI'] ) ) {
		return null;
	}

	$home = normalize( home_url() );
	if ( null === $home ) {
		return null;
	}

	$home_path = (string) wp_parse_url( $home, PHP_URL_PATH );
	$origin    = substr( $home, 0, strlen( $home ) - strlen( $home_path ) );
	$path      = (string) wp_parse_url( wp_unslash( $_SERVER['REQUEST_URI'] ), PHP_URL_PATH ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized

	return collapse_path( $origin . '/' . ltrim( $path, '/' ) );
}

/**
 * Collapses dot segments and repeated slashes in a URL's path.
 *
 * Stops a path being dressed up to look like it is inside a resource.
 *
 * @param string $url Normalised URL.
 * @return string URL with a clean path.
 */
function collapse_path( $url ) {
	$path   = (string) wp_parse_url( $url, PHP_URL_PATH );
	$origin = substr( $url, 0, strlen( $url ) - strlen( $path ) );

	$segments = [];
	foreach ( explode( '/', rawurldecode( $path ) ) as $segment ) {
		if ( '' === $segment || '.' === $segment ) {
			continue;
		}
		if ( '..' === $segment ) {
			array_pop( $segments );
			continue;
		}
		$segments[] = $segment;
	}

	return untrailingslashit( $origin . '/' . implode( '/', $segments ) );
}

/**
 * Checks whether the current request may use a token bound to a resource.
 *
 * REST requests are let through here and checked against their route at
 * dispatch, by check_rest_request().
 *
 * @param string $resource_url Normalised resource URL the token was issued for.
 * @return bool True if the request may use the token.
 */
function current_request_is_within( $resource_url ) {
	if ( is_rest_request() ) {
		return true;
	}

	return is_within( get_current_request_url(), $resource_url );
}

/**
 * Checks a REST route against the resource of the current token.
 *
 * @param string $route REST route being dispatched.
 * @return WP_Error|null Error if the token is bound to another resource, null otherwise.
 */
function check_route( $route ) {
	$token = \WP\OAuth2\Authentication\get_authenticated_token();
	if ( ! $token || null === $token->get_resource() ) {
		return null;
	}

	if ( is_within( get_route_url( $route ), $token->get_resource() ) ) {
		return null;
	}

	global $oauth2_error;
	$oauth2_error = wrong_resource();

	return $oauth2_error;
}

/**
 * Rejects a REST request whose route is outside the token's resource.
 *
 * Attached to the rest_authentication_errors filter, so it runs before the
 * request is dispatched, against the route WordPress actually serves.
 *
 * @param WP_Error|null|true $error Current authentication result.
 * @return WP_Error|null|true Error if the token cannot be used on this route, otherwise the current result.
 */
function check_rest_request( $error ) {
	if ( is_wp_error( $error ) || empty( $GLOBALS['wp']->query_vars['rest_route'] ) || ! is_string( $GLOBALS['wp']->query_vars['rest_route'] ) ) {
		return $error;
	}

	$route_error = check_route( $GLOBALS['wp']->query_vars['rest_route'] );

	return $route_error ? $route_error : $error;
}

/**
 * Rejects a dispatched route that is outside the token's resource.
 *
 * Attached to the rest_request_before_callbacks filter, which also runs for
 * each request in a batch and for internal requests.
 *
 * @param mixed           $response Response so far, or an error.
 * @param array           $handler  Route handler.
 * @param WP_REST_Request $request  Request being dispatched.
 * @return mixed Error if the token cannot be used on this route, otherwise the response.
 */
function check_dispatched_request( $response, $handler, $request ) {
	if ( is_wp_error( $response ) || ! $request instanceof \WP_REST_Request ) {
		return $response;
	}

	$route_error = check_route( $request->get_route() );

	return $route_error ? $route_error : $response;
}

/**
 * Builds the error for a token used outside its resource.
 *
 * @return WP_Error Error with a 401 status.
 */
function wrong_resource() {
	return new WP_Error(
		'oauth2.authentication.wrong_resource',
		__( 'Access token is not valid for this resource.', 'oauth2' ),
		[
			'status' => WP_Http::UNAUTHORIZED,
		]
	);
}

/**
 * Builds the error for a resource that cannot be used.
 *
 * @return WP_Error Error with the `invalid_target` OAuth error code.
 */
function invalid_target() {
	return new WP_Error(
		'oauth2.resource_indicators.invalid_target',
		__( 'The requested resource is not valid for this server.', 'oauth2' ),
		[
			'status' => WP_Http::BAD_REQUEST,
			'error'  => 'invalid_target',
		]
	);
}
