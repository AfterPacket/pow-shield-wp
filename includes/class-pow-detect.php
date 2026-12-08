<?php
declare(strict_types=1);

if (!defined('ABSPATH')) {
    exit;
}

/**
 * Behavioural detection, WordPress edition (Item 4).
 *
 * The signals themselves live in the core library and run inside the gate for every gated request of a verified pass:
 *   - honeypot decoy paths (/.env, /.git, /backup.sql ...): a hit revokes the pass cookie and blocks the address (enforce)
 *   - asset-ratio beacon: PowGate::afterAllow() sends `Link: </?pow_shield_beacon=TOKEN>; rel=preload; as=image`; the browser fetches the
 *     image by itself, Pow_Shield_Core::serve_beacon() credits the pass cookie that comes with it
 *   - request velocity, 404 ratio (recorded by a shutdown hook: WordPress's status_header(404) is what http_response_code() reports),
 *     default-tool / headless User-Agents (scored, never blocked), an empty User-Agent (the only hard block, enforce mode)
 *   - the signals fold into one score; AB_REVOKE_SCORE revokes the cookie id (tier 3 or 403)
 *
 * What this class adds is the WordPress side: the robots.txt decoy.  The WordPress rewrite rules already send every request for a path that
 * does not exist to index.php (Apache .htaccess, nginx try_files), so the decoys reach the gate without server configuration - as long as the
 * web server does not answer them itself (e.g. an nginx `location ~ /\.` deny rule: remove it for the decoy paths, or accept that those never
 * reach WordPress).  Logged-in users are never gated and therefore never trip a signal.
 */
final class Pow_Shield_Detect
{
    public static function init(): void
    {
        add_filter('robots_txt', [__CLASS__, 'robots_txt'], 99, 2);
    }

    /**
     * Well-behaved crawlers stay away from the decoys; scrapers that read robots.txt for "interesting" paths do not.  The lines go into
     * WordPress's own `User-agent: *` group (a second group for the same agent is legal but parsers differ).
     *
     * @param mixed $output
     * @param mixed $public
     */
    public static function robots_txt($output, $public = true): string
    {
        $output = (string)$output;
        if ($public === '0' || $public === 0 || $public === false) {
            return $output;                  // "discourage search engines": WordPress already says Disallow: /
        }
        try {
            if (PowHoneypot::mode() === 'off' || PowKeys::readiness() !== null) {
                return $output;
            }
            $lines = [];
            foreach (PowHoneypot::rawPaths() as $p) {
                $lines[] = 'Disallow: ' . $p;
            }
        } catch (Throwable $e) {
            return $output;
        }
        if (!$lines) {
            return $output;
        }
        if (preg_match('/^User-agent:[ \t]*\*[ \t]*\r?$/mi', $output, $m, PREG_OFFSET_CAPTURE)) {
            $pos = $m[0][1] + strlen($m[0][0]);
            return substr($output, 0, $pos) . "\n" . implode("\n", $lines) . substr($output, $pos);
        }
        return rtrim($output) . "\n\nUser-agent: *\n" . implode("\n", $lines) . "\n";
    }
}
