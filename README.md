# OAuth 2.0 for WordPress

Connect applications to your WordPress site without ever giving away your password.

This plugin uses the OAuth 2 protocol to allow delegated authorization; that is, to allow applications to access a site using a set of secondary credentials. This allows server administrators to control which applications can access the site, as well as allowing users to control which applications have access to their data.

This plugin only supports WordPress >= 4.8.

Requires PHP 7.4 or higher.

## Proof Key for Code Exchange (PKCE)

The plugin supports PKCE ([RFC 7636](https://tools.ietf.org/html/rfc7636)) for
the `authorization_code` grant, as protection against authorization code
interception. To use it, add two extra parameters to the initial
authorization request:

* `code_challenge` (required)
* `code_challenge_method` (optional, defaults to `plain`; use `S256`)

`S256` derives the challenge from a code verifier by SHA-256 hashing it, then
base64url-encoding the digest with no padding. For example:

```
code_verifier  = dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk
code_challenge = E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM
```

This is **not** the same as `base64_encode( hash( 'sha256', $verifier ) )` —
that encodes the hex digest with standard base64, which is a different, wrong
value that RFC 7636's own worked example above will catch.

When exchanging the code for a token, pass the original `code_verifier` as an
extra parameter to the token endpoint. The server derives the challenge from
it the same way and checks it matches the one supplied at authorization time.

A client can be marked to require PKCE from its edit screen under
**Users → Applications**. When required, only `S256` satisfies the
requirement — `plain` remains an accepted method generally, but does not
count as PKCE having been used, since it offers no protection against a
malicious app on the same device reading the authorization request.

Filters: `oauth2.pkce.allow_plain` (return false to accept only `S256` as the `code_challenge_method`) and `oauth2.pkce.required` (override whether PKCE is required for a given client).

## Scopes

The plugin defines no scopes of its own. A plugin that protects a resource
registers the scopes it understands, with a description that is shown on the
authorization screen:

```php
add_filter( 'oauth2.scopes', function ( $scopes ) {
	$scopes['posts:read']  = __( 'Read your posts', 'my-plugin' );
	$scopes['posts:write'] = __( 'Edit your posts', 'my-plugin' );
	return $scopes;
} );
```

Once scopes are registered:

* Clients can send a space-delimited `scope` parameter on the authorization
  request, or on the token request for the `client_credentials` grant. An
  unknown scope is rejected with `invalid_scope`.
* The granted scopes are stored on the authorization code and the access
  token, and returned in the `scope` field of the token response.
* `scopes_supported` is published in the authorization server and protected
  resource metadata.

A token issued without a `scope`, or before any scopes were registered, is not
limited. While no scopes are registered, the `scope` parameter is ignored.

The plugin does not check scopes against capabilities. The plugin that
registered them checks them in its own permission callbacks:

```php
use WP\OAuth2\Authentication;

function permission_callback() {
	if ( ! Authentication\token_allows_scope( 'posts:write' ) ) {
		return Authentication\create_insufficient_scope_error( 'posts:write' );
	}

	return current_user_can( 'edit_posts' );
}
```

`token_allows_scope()` returns true for requests that did not use an access
token, such as cookie or Application Password requests. The error is a 403,
sent with a `WWW-Authenticate` challenge carrying `error="insufficient_scope"`
and the needed scope (RFC 6750 section 3.1). `get_authenticated_token()`
returns the access token used for the request, if any.

## Token lifetimes and refresh tokens

Access tokens from the `authorization_code` grant do not expire by default.
To give them a lifetime:

```php
add_filter( 'oauth2.access_token.ttl', function () {
	return HOUR_IN_SECONDS;
} );
```

An access token that expires comes with a refresh token. The token response
then includes `expires_in` and `refresh_token`, and the client gets a new pair
with the `refresh_token` grant:

```
POST /wp-json/oauth2/access_token

grant_type=refresh_token&client_id=<client ID>&refresh_token=<refresh token>
```

* Send the refresh token in the request body. Confidential clients also
  authenticate with their secret, as on the `authorization_code` grant.
* Each refresh token works once. Using it revokes the access token it came
  with and issues a new access token and refresh token.
* An unknown, used, expired or other client's refresh token gets
  `invalid_grant`.
* The new tokens keep the original scopes. A client can ask for fewer with
  `scope`, but not for more.
* Revoking an access token also revokes its refresh token.

Refresh tokens do not expire by default. Each refresh issues a new one, so a
lifetime limits how long a client can go without refreshing:

```php
add_filter( 'oauth2.refresh_token.ttl', function () {
	return 30 * DAY_IN_SECONDS;
} );
```

## Resource indicators

A client can ask for a token that only works on one resource, with the
`resource` parameter from RFC 8707. MCP clients do this with the URL of the
MCP server, as advertised in the protected resource metadata.

* Send `resource` on the authorization request, and optionally again on the
  token request. A token request can only repeat the resource of the
  authorization code, or add one if the code had none.
* The resource must be an absolute URL on the site or its REST API, with no
  query or fragment. Anything else is rejected with `invalid_target`. With
  plain permalinks the REST API has no path of its own, so only the site URL
  can be used.
* The token is only accepted on requests to that URL or below it, so a token
  issued for `https://example.com/wp-json/mcp` cannot be used on
  `https://example.com/wp-json/wp/v2/users`. REST requests are checked
  against the route being dispatched, including each request in a batch.
  Other requests get a 401 with an `invalid_token` challenge.
* Refreshed tokens keep the resource.

Tokens issued without a resource work everywhere, as before. To limit which
resources can be requested:

```php
add_filter( 'oauth2.resource_indicators.is_valid', function ( $is_valid, $resource ) {
	return $is_valid && 0 === strpos( $resource, untrailingslashit( rest_url( 'mcp' ) ) );
}, 10, 2 );
```

## CLI Commands

### PKCE

Generate a random code verifier and its matching code challenge, for manually
testing a PKCE flow:

```
wp oauth2 generate-code-challenge
```

## Contributors Welcome!

This plugin works and is in use in several production environments, but the user experience and documentation could be substantially improved. We welcome input and contributions to make this tool better!


## Credits

This plugin is licensed under the GNU General Public License v2 or later:

> Copyright 2017 by the contributors.
>
> This program is free software; you can redistribute it and/or modify
> it under the terms of the GNU General Public License as published by
> the Free Software Foundation; either version 2 of the License, or
> (at your option) any later version.
>
> This program is distributed in the hope that it will be useful,
> but WITHOUT ANY WARRANTY; without even the implied warranty of
> MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
> GNU General Public License for more details.
>
> You should have received a copy of the GNU General Public License
> along with this program; if not, write to the Free Software
> Foundation, Inc., 51 Franklin St, Fifth Floor, Boston, MA  02110-1301  USA

Thanks to the contributors at the WCEU 2017 Contributor Day who were responsible for getting this plugin off the ground and into a usable state: @almirbi, @richardsweeney, @tfrommen.
