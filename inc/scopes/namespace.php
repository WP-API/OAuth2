<?php
/**
 * Scopes that clients can request, and the checks for them.
 *
 * The plugin defines no scopes itself. A plugin that protects a resource
 * registers the scopes it understands with the `oauth2.scopes` filter, and
 * checks them against the current token with
 * WP\OAuth2\Authentication\token_allows_scope().
 *
 * @package WordPress
 * @subpackage JSON API
 */

namespace WP\OAuth2\Scopes;

use WP_Error;
use WP_Http;

/**
 * Gets the scopes clients can request.
 *
 * @return string[] Map of scope to the description shown on the authorization screen.
 */
function get_registered() {
	/**
	 * Filter the scopes clients can request.
	 *
	 * No scopes are registered by default. While none are, the `scope`
	 * parameter is ignored and tokens are not limited, as before scopes
	 * were supported.
	 *
	 * Scope names follow RFC 6749 section 3.3: printable ASCII, with no
	 * spaces, double quotes or backslashes. Invalid names are dropped.
	 *
	 * @param string[] $scopes Map of scope to a description of what it allows, e.g.
	 *                         `[ 'posts:read' => 'Read your posts' ]`.
	 */
	$scopes = apply_filters( 'oauth2.scopes', [] );
	if ( ! is_array( $scopes ) ) {
		return [];
	}

	$registered = [];
	foreach ( $scopes as $scope => $description ) {
		$scope = (string) $scope;
		if ( ! is_valid_name( $scope ) ) {
			continue;
		}

		$registered[ $scope ] = is_string( $description ) ? $description : '';
	}

	return $registered;
}

/**
 * Gets the names of the scopes clients can request.
 *
 * @return string[] Scope names.
 */
function get_supported() {
	return array_map( 'strval', array_keys( get_registered() ) );
}

/**
 * Checks whether a string is a valid scope name.
 *
 * @param string $scope Scope name.
 * @return bool True if the name is valid, false otherwise.
 */
function is_valid_name( $scope ) {
	return is_string( $scope ) && 1 === preg_match( '/^[\x21\x23-\x5B\x5D-\x7E]+$/', $scope );
}

/**
 * Splits a space-delimited `scope` parameter into scope names.
 *
 * @param mixed $scope Value of the `scope` parameter.
 * @return string[] Scope names, without duplicates.
 */
function parse( $scope ) {
	if ( ! is_string( $scope ) ) {
		return [];
	}

	$scopes = preg_split( '/ +/', trim( $scope ), -1, PREG_SPLIT_NO_EMPTY );

	return array_values( array_unique( $scopes ) );
}

/**
 * Formats scope names as a space-delimited `scope` value.
 *
 * @param string[] $scopes Scope names.
 * @return string Space-delimited scopes.
 */
function format( array $scopes ) {
	return implode( ' ', $scopes );
}

/**
 * Validates a requested `scope` parameter.
 *
 * @param mixed $scope Value of the `scope` parameter, or null if it was not sent.
 * @return string[]|null|WP_Error Requested scopes, null if the token should
 *                                not be limited (no scope requested, or no
 *                                scopes registered), or an error for an
 *                                unknown scope.
 */
function validate( $scope ) {
	$supported = get_supported();
	if ( empty( $supported ) ) {
		return null;
	}

	$requested = parse( $scope );
	if ( empty( $requested ) ) {
		return null;
	}

	$unknown = array_diff( $requested, $supported );
	if ( ! empty( $unknown ) ) {
		return new WP_Error(
			'oauth2.scopes.validate.invalid_scope',
			/* translators: %s: space-separated list of scopes */
			sprintf( __( 'Unknown scope: %s', 'oauth2' ), format( $unknown ) ),
			[
				'status' => WP_Http::BAD_REQUEST,
				'error'  => 'invalid_scope',
			]
		);
	}

	return $requested;
}

/**
 * Lists the requested scopes on the authorization screen.
 *
 * @param string[]|null $scopes Requested scopes, or null if the token will not be limited.
 */
function render_requested( $scopes ) {
	if ( empty( $scopes ) ) {
		return;
	}

	$registered = get_registered();

	echo '<div class="login-scope">';
	printf( '<h4>%s</h4>', esc_html__( 'This will allow it to:', 'oauth2' ) );
	echo '<ul>';
	foreach ( $scopes as $scope ) {
		$description = ! empty( $registered[ $scope ] ) ? $registered[ $scope ] : $scope;
		printf( '<li>%s</li>', esc_html( $description ) );
	}
	echo '</ul>';
	echo '</div>';
}
