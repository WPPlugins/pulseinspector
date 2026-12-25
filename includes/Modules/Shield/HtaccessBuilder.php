<?php
/**
 * Apache 2.4+ and OpenLiteSpeed compatible .htaccess rule generator for the Shield module.
 *
 * @package PulseInspector\Modules\Shield
 */

namespace PulseInspector\Modules\Shield;

defined( 'ABSPATH' ) || exit;

/**
 * Class HtaccessBuilder
 */
final class HtaccessBuilder {

	/**
	 * Default aggressive AI crawlers and SEO scraper User-Agent tokens.
	 * Legitimate search engines (Google, Bing, Apple, DuckDuckGo) and payment webhooks are excluded.
	 *
	 * @var array<int, string>
	 */
	private const DEFAULT_BLOCKED_BOTS = array(
		'GPTBot',
		'ChatGPT-User',
		'OAI-SearchBot',
		'ClaudeBot',
		'Claude-Web',
		'anthropic-ai',
		'CCBot',
		'Bytespider',
		'Amazonbot',
		'SemrushBot',
		'AhrefsBot',
		'MJ12bot',
		'DotBot',
		'BLEXBot',
		'DataForSeoBot',
		'PetalBot',
		'meta-externalagent',
		'PerplexityBot',
		'Scrapy',
	);

	/**
	 * Always-allowed search engine and payment webhook User-Agent tokens.
	 *
	 * @var array<int, string>
	 */
	private const PROTECTED_USER_AGENTS = array(
		'Googlebot',
		'Bingbot',
		'Applebot',
		'DuckDuckBot',
		'Stripe',
		'PayPal',
		'WayForPay',
		'LiqPay',
		'Monobank',
		'MonoPay',
	);

	/**
	 * Parses and sanitizes user-provided User-Agent whitelist tokens safely for Apache regex usage.
	 *
	 * @param string $raw_whitelist Comma- or newline-separated User-Agent fragments.
	 * @return array<int, string>
	 */
	public static function parse_whitelist( string $raw_whitelist ): array {
		if ( '' === trim( $raw_whitelist ) ) {
			return array();
		}

		$parts  = preg_split( '/[\r\n,]+/', $raw_whitelist );
		$tokens = array();

		if ( ! is_array( $parts ) ) {
			return $tokens;
		}

		foreach ( $parts as $part ) {
			$clean = trim( sanitize_text_field( (string) $part ) );
			if ( '' === $clean || strlen( $clean ) > 64 ) {
				continue;
			}

			// Allow only safe User-Agent identifier characters so regex syntax can never break.
			if ( 1 !== preg_match( '/^[A-Za-z0-9._\- ]+$/', $clean ) ) {
				continue;
			}

			$tokens[ strtolower( $clean ) ] = $clean;
		}

		return array_values( array_slice( $tokens, 0, 50 ) );
	}

	/**
	 * Builds Apache 2.4+ and OpenLiteSpeed compatible mod_rewrite rules for SafeRollback::apply_rules().
	 *
	 * @param array<string, mixed> $config Shield module configuration array.
	 * @return array<int, string> Directive lines to place inside # BEGIN PulseInspector ... # END PulseInspector.
	 */
	public static function build( array $config ): array {
		$rules = array();

		// 1. Protect sensitive files & hidden dotfiles (keep .well-known accessible for SSL/ACME).
		if ( ! empty( $config['protect_sensitive_files'] ) ) {
			$rules[] = '# Protect sensitive system files and hidden dotfiles';
			$rules[] = 'RewriteCond %{ENV:REDIRECT_STATUS} ^$';
			$rules[] = 'RewriteRule ^(?:wp-config\.php|wp-config-sample\.php|readme\.html|license\.txt)$ - [F,L,NC]';
			$rules[] = 'RewriteCond %{ENV:REDIRECT_STATUS} ^$';
			$rules[] = 'RewriteCond %{REQUEST_URI} !^/\.well-known/ [NC]';
			$rules[] = 'RewriteRule (?:^|/)\.(?!well-known(?:/|$)) - [F,L]';
		}

		// 2. Forbid PHP execution inside wp-content/uploads/.
		if ( ! empty( $config['protect_uploads_php'] ) ) {
			$rules[] = '# Forbid PHP execution inside wp-content/uploads/';
			$rules[] = 'RewriteCond %{ENV:REDIRECT_STATUS} ^$';
			$rules[] = 'RewriteRule ^wp-content/uploads/.*\.(?:php[0-9]?|phtml|phar)$ - [F,L,NC]';
		}

		// 3. Full XML-RPC block at web-server level (before PHP).
		if ( isset( $config['xmlrpc_mode'] ) && 'block' === $config['xmlrpc_mode'] ) {
			$rules[] = '# Block xmlrpc.php before PHP';
			$rules[] = 'RewriteCond %{ENV:REDIRECT_STATUS} ^$';
			$rules[] = 'RewriteRule ^xmlrpc\.php$ - [F,L,NC]';
		}

		// 4. Aggressive AI crawlers & SEO scrapers with protected search/webhook & custom whitelist.
		if ( ! empty( $config['block_ai_seo_bots'] ) ) {
			$custom_whitelist = self::parse_whitelist( (string) ( $config['bot_whitelist'] ?? '' ) );
			$whitelist_all    = array_values( array_unique( array_merge( self::PROTECTED_USER_AGENTS, $custom_whitelist ) ) );

			$escaped_allow = array_map( array( __CLASS__, 'escape_regex_token' ), $whitelist_all );
			$escaped_block = array_map( array( __CLASS__, 'escape_regex_token' ), self::DEFAULT_BLOCKED_BOTS );

			$rules[] = '# Block aggressive AI crawlers and SEO scrapers before PHP (including /wp-json/)';
			$rules[] = 'RewriteCond %{ENV:REDIRECT_STATUS} ^$';
			$rules[] = 'RewriteCond %{THE_REQUEST} !^[A-Z]+\s+/wp-admin(?:/|\?|\s) [NC]';
			if ( ! empty( $escaped_allow ) ) {
				$rules[] = 'RewriteCond %{HTTP_USER_AGENT} !(' . implode( '|', $escaped_allow ) . ') [NC]';
			}
			$rules[] = 'RewriteCond %{HTTP_USER_AGENT} (' . implode( '|', $escaped_block ) . ') [NC]';
			$rules[] = 'RewriteRule ^ - [F,L]';
		}

		// 5. Search (?s=) flood & junk filter query protection (primary pass only; safe for WooCommerce & /wp-json/).
		if ( ! empty( $config['block_search_flood'] ) ) {
			$rules[] = '# Protect against search (?s=) flood and abusive filter query chains';
			$rules[] = 'RewriteCond %{ENV:REDIRECT_STATUS} ^$';
			$rules[] = 'RewriteCond %{THE_REQUEST} !^[A-Z]+\s+/(wp-admin|wp-json|cart|checkout|my-account)(?:/|\?|\s) [NC]';
			$rules[] = 'RewriteCond %{QUERY_STRING} (?:(?:^|&)s=(?:[^&]{120,}|.*(?:http://|https://|<script|%3Cscript|union%20select|select%20))|(?:&filter_[^=]+=[^&]*){5,}) [NC]';
			$rules[] = 'RewriteRule ^ - [F,L]';
		}

		// 6. Strict mode extras: empty User-Agent POST to login/comments & obvious query exploit probes.
		if ( ! empty( $config['strict_query_filter'] ) ) {
			$rules[] = '# Strict mode: block empty User-Agent POST to login/comments';
			$rules[] = 'RewriteCond %{ENV:REDIRECT_STATUS} ^$';
			$rules[] = 'RewriteCond %{REQUEST_METHOD} ^POST$ [NC]';
			$rules[] = 'RewriteCond %{THE_REQUEST} ^POST\s+/(wp-login\.php|wp-comments-post\.php)(?:\?|\s) [NC]';
			$rules[] = 'RewriteCond %{HTTP_USER_AGENT} ^$';
			$rules[] = 'RewriteRule ^ - [F,L]';

			$rules[] = '# Strict mode: block obvious exploit query string probes';
			$rules[] = 'RewriteCond %{ENV:REDIRECT_STATUS} ^$';
			$rules[] = 'RewriteCond %{THE_REQUEST} !^[A-Z]+\s+/(wp-admin|wp-json)(?:/|\?|\s) [NC]';
			$rules[] = 'RewriteCond %{QUERY_STRING} (\.\./|\.\.\\|base64_encode\(|<script|%3Cscript|GLOBALS\[|_REQUEST\[) [NC]';
			$rules[] = 'RewriteRule ^ - [F,L]';
		}

		if ( empty( $rules ) ) {
			return array();
		}

		return array_merge(
			array(
				'<IfModule mod_rewrite.c>',
				'RewriteEngine On',
			),
			$rules,
			array(
				'</IfModule>',
			)
		);
	}

	/**
	 * Escapes a sanitized User-Agent token for safe inclusion inside an Apache RewriteCond PCRE group.
	 *
	 * @param string $token Sanitized token.
	 * @return string
	 */
	private static function escape_regex_token( string $token ): string {
		$quoted = preg_quote( $token, '/' );

		return str_replace( ' ', '\ ', $quoted );
	}
}
