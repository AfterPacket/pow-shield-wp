<?php
declare(strict_types=1);

defined('ABSPATH') || exit;   // WordPress direct-access guard (added by scripts/sync-lib.php)

/**
 * Product version (single source of truth for PHP code; the repository-level `VERSION` file and every place
 * that prints a version are kept in sync with `php scripts/set-version.php`, and a unit test fails when they drift).
 *
 * Do not confuse with the *token format* version (`v3` in `v3.<payload>.<mac>`), which only changes when the wire
 * format changes.  Semantic versioning: MAJOR.MINOR.PATCH, `-dev` marks an unreleased development build.
 */
final class PowVersion
{
    public const VERSION = '3.0.0-main';
    public const NAME = 'pow-shield-php';
    public const TOKEN_FORMAT = 3;

    /** @var array{name:string,version:string}|null embedder's own product name/version (e.g. the WordPress plugin) */
    private static ?array $product = null;

    /** An embedding product shows ITS version on the challenge page instead of the library's. */
    public static function setProduct(string $name, string $version): void
    {
        self::$product = ['name' => $name, 'version' => $version];
    }

    public static function clearProduct(): void
    {
        self::$product = null;
    }

    /** "PoW Shield v3.0.0-main" */
    public static function label(): string
    {
        return self::$product !== null
            ? self::$product['name'] . ' v' . self::$product['version']
            : 'PoW Shield v' . self::VERSION;
    }

    /** Whether the version may be shown to visitors on the challenge page (AB_SHOW_VERSION, default on). */
    public static function visible(): bool
    {
        return PowConfig::bool('AB_SHOW_VERSION', true);
    }
}

if (!defined('POW_SHIELD_VERSION')) {
    define('POW_SHIELD_VERSION', PowVersion::VERSION);
}
