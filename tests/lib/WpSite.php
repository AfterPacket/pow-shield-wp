<?php
declare(strict_types=1);

require_once __DIR__ . '/Loopback.php';

/**
 * A REAL WordPress site for the integration tests: WordPress core + a MariaDB/MySQL database + the plugin from this repository,
 * served by `php -S 127.0.0.1:<port>`.  Loopback only: WP_HTTP_BLOCK_EXTERNAL is on (WordPress itself cannot reach the internet from
 * the test site), the HTTP client refuses every non-loopback target.
 *
 * Needs (environment):
 *   AB_TEST_WP_DIR    an extracted WordPress directory (wordpress.org/latest.zip)
 *   AB_TEST_DB_HOST / AB_TEST_DB_PORT / AB_TEST_DB_USER / AB_TEST_DB_PASS   a MariaDB/MySQL server on loopback (default 127.0.0.1:3306 root, no password)
 * Missing pieces make the tests SKIP, never fail.
 */
final class WpEnv
{
    private static ?string $core = null;
    private static ?string $skip = null;
    private static bool $checked = false;

    public static function skipReason(): ?string
    {
        if (self::$checked) {
            return self::$skip;
        }
        self::$checked = true;
        $dir = getenv('AB_TEST_WP_DIR');
        if (!$dir || !is_file($dir . '/wp-load.php')) {
            return self::$skip = 'AB_TEST_WP_DIR (an extracted WordPress) is not set';
        }
        if (!extension_loaded('mysqli')) {
            return self::$skip = 'PHP mysqli extension is not loaded';
        }
        mysqli_report(MYSQLI_REPORT_OFF);
        $db = @new mysqli(self::dbHost(), self::dbUser(), self::dbPass(), '', self::dbPort());
        if ($db->connect_errno) {
            return self::$skip = 'no MariaDB/MySQL on ' . self::dbHost() . ':' . self::dbPort() . ' (' . $db->connect_error . ')';
        }
        $db->close();
        return self::$skip = null;
    }

    public static function dbHost(): string
    {
        return (string)(getenv('AB_TEST_DB_HOST') ?: '127.0.0.1');
    }

    public static function dbPort(): int
    {
        return (int)(getenv('AB_TEST_DB_PORT') ?: 3306);
    }

    public static function dbUser(): string
    {
        return (string)(getenv('AB_TEST_DB_USER') ?: 'root');
    }

    public static function dbPass(): string
    {
        return (string)(getenv('AB_TEST_DB_PASS') ?: '');
    }

    public static function db(): mysqli
    {
        Loopback::assert(self::dbHost());
        $db = new mysqli(self::dbHost(), self::dbUser(), self::dbPass(), '', self::dbPort());
        $db->set_charset('utf8mb4');
        return $db;
    }

    /** One prepared WordPress core copy per run (wp-config.php reads everything from the environment). */
    public static function core(string $root): string
    {
        if (self::$core !== null) {
            return self::$core;
        }
        $src = rtrim((string)getenv('AB_TEST_WP_DIR'), '/\\');
        $ver = '';
        if (preg_match("/wp_version = '([^']+)'/", (string)@file_get_contents($src . '/wp-includes/version.php'), $m)) {
            $ver = $m[1];
        }
        $dst = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'abwp_core_' . substr(md5($src . $ver), 0, 10);
        if (!is_file($dst . '/.pow-ready')) {
            self::rcopy($src, $dst);
            $salts = '';
            foreach (['AUTH_KEY', 'SECURE_AUTH_KEY', 'LOGGED_IN_KEY', 'NONCE_KEY', 'AUTH_SALT', 'SECURE_AUTH_SALT', 'LOGGED_IN_SALT', 'NONCE_SALT'] as $c) {
                $salts .= "define('$c', '" . bin2hex(random_bytes(32)) . "');\n";
            }
            file_put_contents($dst . '/wp-config.php', "<?php\n"
                . "define('DB_NAME', getenv('WPT_DB')); define('DB_USER', getenv('WPT_DB_USER')); define('DB_PASSWORD', getenv('WPT_DB_PASS'));\n"
                . "define('DB_HOST', getenv('WPT_DB_HOST')); define('DB_CHARSET', 'utf8mb4'); define('DB_COLLATE', '');\n"
                . $salts
                . "\$table_prefix = 'wp_';\n"
                . "define('WP_DEBUG', true); define('WP_DEBUG_DISPLAY', false); define('WP_DEBUG_LOG', getenv('WPT_DEBUG_LOG') ?: false);\n"
                . "define('WP_HOME', getenv('WPT_URL')); define('WP_SITEURL', getenv('WPT_URL'));\n"
                . "define('DISABLE_WP_CRON', true); define('AUTOMATIC_UPDATER_DISABLED', true); define('WP_AUTO_UPDATE_CORE', false); define('FS_METHOD', 'direct');\n"
                . "define('WP_HTTP_BLOCK_EXTERNAL', true); define('WP_ACCESSIBLE_HOSTS', '127.0.0.1,localhost');\n"
                . "foreach (json_decode((string)getenv('WPT_CONSTANTS'), true) ?: [] as \$k => \$v) { if (!defined(\$k)) { define(\$k, \$v); } }\n"
                . "if (!defined('ABSPATH')) { define('ABSPATH', __DIR__ . '/'); }\n"
                . "require_once ABSPATH . 'wp-settings.php';\n");
            file_put_contents($dst . '/.pow-ready', $ver);
        }
        self::syncPlugin($root, $dst);
        copy($root . '/tests/site/wp-router.php', $dst . '/wp-router.php');
        copy($root . '/tests/site/install.php', $dst . '/pow-test-install.php');
        copy($root . '/tests/site/eval.php', $dst . '/pow-test-eval.php');
        copy($root . '/tests/site/echo.php', $dst . '/pow-test-echo.php');
        @mkdir($dst . '/wp-content/mu-plugins', 0775, true);
        copy($root . '/tests/site/mu-spy.php', $dst . '/wp-content/mu-plugins/pow-test-spy.php');
        return self::$core = $dst;
    }

    /** The plugin exactly as shipped (no tests, no docs, no .git). */
    private static function syncPlugin(string $root, string $core): void
    {
        $dst = $core . '/wp-content/plugins/pow-shield';
        self::rrm($dst);
        @mkdir($dst, 0775, true);
        foreach (['pow-shield.php', 'uninstall.php', 'readme.txt'] as $f) {
            if (is_file($root . '/' . $f)) {
                copy($root . '/' . $f, $dst . '/' . $f);
            }
        }
        foreach (['includes', 'assets'] as $d) {
            self::rcopy($root . '/' . $d, $dst . '/' . $d);
        }
    }

    private static ?string $template = null;

    /**
     * A WordPress database installed ONCE per run (about 8 s); every test site is a cheap SQL copy of it.  The site URL is taken from
     * the WP_HOME / WP_SITEURL constants at run time, so the stored value does not matter.
     */
    public static function template(string $root): string
    {
        if (self::$template !== null) {
            return self::$template;
        }
        $core = self::core($root);
        $name = 'abwp_tpl_' . bin2hex(random_bytes(4));
        $db = self::db();
        $db->query('CREATE DATABASE `' . $name . '` CHARACTER SET utf8mb4');
        $db->close();
        $env = array_merge(getenv(), [
            'WPT_DB' => $name, 'WPT_DB_USER' => self::dbUser(), 'WPT_DB_PASS' => self::dbPass(), 'WPT_DB_HOST' => self::dbHost() . ':' . self::dbPort(),
            'WPT_URL' => 'http://127.0.0.1:1', 'WPT_CONSTANTS' => '{"AB_LOG_LEVEL":"off","AB_COOKIE_SECURE":"0"}', 'WPT_OPTIONS' => '{}',
        ]);
        $p = proc_open([PHP_BINARY, $core . '/pow-test-install.php'], [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, $core, $env);
        $out = stream_get_contents($pipes[1]) . stream_get_contents($pipes[2]);
        if (proc_close($p) !== 0) {
            throw new RuntimeException('template install failed: ' . $out);
        }
        register_shutdown_function(static function () use ($name): void {
            try {
                $d = WpEnv::db();
                $d->query('DROP DATABASE IF EXISTS `' . $name . '`');
                $d->close();
            } catch (Throwable $e) {
                // best effort
            }
        });
        return self::$template = $name;
    }

    /** Copy every table of the template database into a new database (CREATE TABLE ... LIKE + INSERT ... SELECT). */
    public static function cloneDb(string $from, string $to): void
    {
        $db = self::db();
        $db->query('CREATE DATABASE `' . $to . '` CHARACTER SET utf8mb4');
        $tables = [];
        $res = $db->query('SHOW TABLES FROM `' . $from . '`');
        while ($row = $res->fetch_row()) {
            $tables[] = $row[0];
        }
        foreach ($tables as $t) {
            $db->query('CREATE TABLE `' . $to . '`.`' . $t . '` LIKE `' . $from . '`.`' . $t . '`');
            $db->query('INSERT INTO `' . $to . '`.`' . $t . '` SELECT * FROM `' . $from . '`.`' . $t . '`');
        }
        $db->close();
    }

    public static function rcopy(string $from, string $to): void
    {
        @mkdir($to, 0775, true);
        foreach (scandir($from) ?: [] as $f) {
            if ($f === '.' || $f === '..') {
                continue;
            }
            is_dir("$from/$f") ? self::rcopy("$from/$f", "$to/$f") : copy("$from/$f", "$to/$f");
        }
    }

    public static function rrm(string $d): void
    {
        if (!is_dir($d)) {
            return;
        }
        foreach (scandir($d) ?: [] as $f) {
            if ($f === '.' || $f === '..') {
                continue;
            }
            is_dir("$d/$f") ? self::rrm("$d/$f") : @unlink("$d/$f");
        }
        @rmdir($d);
    }
}

final class WpSite
{
    public int $port;
    public string $url;
    public string $db;
    public string $dir;
    public string $logDir;
    /** @var array<string,string> */
    private array $env;
    private string $core;
    /** @var resource|null  php -S, or nginx */
    private $proc = null;
    /** @var resource|null  php-cgi (nginx mode only) */
    private $cgi = null;
    /** @var array{kind:string,realip?:bool,dotfile_deny?:bool,log_deny?:bool} */
    private array $server;
    public const ADMIN_PASS = 'AdminPass-123!';

    /**
     * @param array<string,string|int|bool> $constants wp-config constants for this site (AB_* settings, POW_SHIELD_*)
     * @param array<string,mixed>           $options    plugin settings saved through the settings API (Pow_Shield_Settings::update)
     * @param array<string,mixed>           $server     ['kind' => 'php'] (php -S, default) or ['kind' => 'nginx', 'realip' => bool, 'dotfile_deny' => bool, 'log_deny' => bool]
     *                                                  nginx + php-cgi (FastCGI) in front of the same WordPress, like a production nginx + PHP-FPM
     */
    public function __construct(array $constants = [], array $options = [], array $server = ['kind' => 'php'])
    {
        $this->server = $server + ['kind' => 'php'];
        $root = dirname(__DIR__, 2);
        $this->core = WpEnv::core($root);
        $this->dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'abwpsite_' . bin2hex(random_bytes(5));
        @mkdir($this->dir . '/log', 0775, true);
        $this->logDir = $this->dir . '/log';
        $this->db = 'abwp_' . bin2hex(random_bytes(5));
        $this->port = self::freePort();
        $this->url = 'http://127.0.0.1:' . $this->port;
        WpEnv::cloneDb(WpEnv::template($root), $this->db);

        $base = [
            'AB_LOG_DIR' => $this->logDir, 'AB_LOG_LEVEL' => 'all',
            'AB_TRUSTED_PROXIES' => '127.0.0.1', 'AB_REALIP_HEADER' => 'CF-Connecting-IP',
            'AB_BITS_MIN' => '6', 'AB_BITS_T0' => '8', 'AB_BITS_T1' => '9', 'AB_BITS_T2' => '10', 'AB_BITS_T3' => '12',
            'AB_BITS_MOBILE' => '8', 'AB_BITS_PRIVACY' => '8', 'AB_VERIFY_RATE' => '1000',
            'AB_COOKIE_SECURE' => '0',                  // plain-HTTP test site
            'AB_ACTION_BITS_BASE' => '8', 'AB_ACTION_CHALLENGE_RATE' => '1000',
        ];
        $this->env = array_merge(getenv(), [
            'WPT_DB' => $this->db, 'WPT_DB_USER' => WpEnv::dbUser(), 'WPT_DB_PASS' => WpEnv::dbPass(),
            'WPT_DB_HOST' => WpEnv::dbHost() . ':' . WpEnv::dbPort(), 'WPT_URL' => $this->url,
            'WPT_CONSTANTS' => (string)json_encode(array_filter(array_merge($base, array_map(static fn($v) => $v === null ? null : (is_bool($v) ? ($v ? '1' : '0') : (string)$v), $constants)), static fn($v) => $v !== null)),
            'WPT_DEBUG_LOG' => $this->dir . '/debug.log',
            'WPT_SPY_FILE' => $this->dir . '/spy.log',
            'WPT_OPTIONS' => (string)json_encode($options),
        ]);
        if ($options) {                                    // settings saved through the plugin's settings API (needs WordPress once)
            $this->wp('Pow_Shield_Settings::boot(); Pow_Shield_Settings::update(json_decode((string)getenv("WPT_OPTIONS"), true)); return true;');
        }
        $this->start();
    }

    private static function freePort(): int
    {
        $s = stream_socket_server('tcp://127.0.0.1:0', $en, $es);
        $name = stream_socket_get_name($s, false);
        fclose($s);
        return (int)substr($name, strrpos($name, ':') + 1);
    }

    /** Run a PHP CLI script from the WordPress root with the site's environment; returns its stdout. */
    private function cli(string $script, array $extraEnv = []): string
    {
        $p = proc_open([PHP_BINARY, $this->core . '/' . $script], [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, $this->core, array_merge($this->env, $extraEnv));
        $out = stream_get_contents($pipes[1]);
        $err = stream_get_contents($pipes[2]);
        $rc = proc_close($p);
        if ($rc !== 0) {
            throw new RuntimeException("$script failed ($rc): " . $out . $err);
        }
        return $out;
    }

    /**
     * Evaluate PHP inside the site's WordPress (CLI, plugin loaded) and return the JSON-decoded return value.
     * @return mixed
     */
    public function wp(string $code)
    {
        $f = $this->dir . '/eval_' . bin2hex(random_bytes(3)) . '.php';
        file_put_contents($f, "<?php\n" . $code . "\n");
        try {
            $out = $this->cli('pow-test-eval.php', ['WPT_EVAL' => $f]);
        } finally {
            @unlink($f);
        }
        if (!preg_match('/<<<JSON(.*)JSON>>>/s', $out, $m)) {
            throw new RuntimeException('no result from wp(): ' . $out);
        }
        return json_decode($m[1], true);
    }

    /**
     * Run several PHP snippets inside the site's WordPress AT THE SAME TIME (separate PHP processes) and return their results in order.
     * Used to prove that the state store is atomic across processes.
     *
     * @param list<string> $codes
     * @return list<mixed>
     */
    public function wpMany(array $codes): array
    {
        $procs = [];
        foreach ($codes as $i => $code) {
            $f = $this->dir . '/par_' . $i . '_' . bin2hex(random_bytes(3)) . '.php';
            file_put_contents($f, "<?php\n" . $code . "\n");
            $p = proc_open([PHP_BINARY, $this->core . '/pow-test-eval.php'], [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, $this->core, array_merge($this->env, ['WPT_EVAL' => $f]));
            $procs[] = [$p, $pipes, $f];
        }
        $res = [];
        foreach ($procs as [$p, $pipes, $f]) {
            $out = stream_get_contents($pipes[1]);
            $err = stream_get_contents($pipes[2]);
            proc_close($p);
            @unlink($f);
            if (!preg_match('/<<<JSON(.*)JSON>>>/s', $out, $m)) {
                throw new RuntimeException('no result from a parallel wp(): ' . $out . $err);
            }
            $res[] = json_decode($m[1], true);
        }
        return $res;
    }

    /** @return array{0:string,1:string}|null [nginx, php-cgi] */
    public static function nginxBinaries(): ?array
    {
        $nginx = getenv('AB_TEST_NGINX') ?: null;
        if ($nginx === null) {
            $out = [];
            @exec((DIRECTORY_SEPARATOR === '\\' ? 'where nginx 2>NUL' : 'command -v nginx 2>/dev/null'), $out);
            $nginx = $out[0] ?? null;
        }
        $cgi = null;
        foreach ([dirname(PHP_BINARY) . DIRECTORY_SEPARATOR . 'php-cgi.exe', dirname(PHP_BINARY) . DIRECTORY_SEPARATOR . 'php-cgi', '/usr/bin/php-cgi'] as $c) {
            if (is_file($c)) {
                $cgi = $c;
                break;
            }
        }
        return ($nginx && is_file($nginx) && $cgi) ? [$nginx, $cgi] : null;
    }

    private static function fwd(string $p): string
    {
        return str_replace('\\', '/', $p);
    }

    /** nginx (the shipped-style WordPress server block) + php-cgi over FastCGI: what nginx + PHP-FPM does in production. */
    private function startNginx(): void
    {
        $bins = self::nginxBinaries();
        if ($bins === null) {
            throw new RuntimeException('nginx / php-cgi not available');
        }
        [$nginx, $cgi] = $bins;
        $cgiPort = self::freePort();
        $d = $this->dir . '/nginx';
        foreach (['logs', 'temp', 'conf'] as $sub) {
            @mkdir("$d/$sub", 0775, true);
        }
        $params = dirname($nginx) . '/conf/fastcgi_params';
        $mime = dirname($nginx) . '/conf/mime.types';
        $extra = '';
        if (!empty($this->server['realip'])) {
            $extra .= "    set_real_ip_from 127.0.0.1;\n    real_ip_header CF-Connecting-IP;\n    real_ip_recursive off;\n";     // ngx_http_realip_module: the README's nginx row
        }
        if (!empty($this->server['dotfile_deny'])) {
            $extra .= "    location ~ /\\.(?!well-known) { deny all; }\n";                                         // a very common hardening rule
        }
        if (!empty($this->server['log_deny'])) {
            $extra .= "    location ~* /pow-shield-logs-[0-9a-f]+/ { deny all; }\n";                              // the rule the README recommends
        }
        $conf = "worker_processes 1;\nerror_log " . self::fwd($d) . "/logs/error.log info;\npid " . self::fwd($d) . "/logs/nginx.pid;\n"
            . "events { worker_connections 256; }\nhttp {\n  access_log off;\n  default_type application/octet-stream;\n"
            . (is_file($mime) ? "  include " . self::fwd($mime) . ";\n" : '')
            . "  client_body_temp_path " . self::fwd($d) . "/temp/body; fastcgi_temp_path " . self::fwd($d) . "/temp/fcgi;\n"
            . "  proxy_temp_path " . self::fwd($d) . "/temp/proxy; uwsgi_temp_path " . self::fwd($d) . "/temp/uwsgi; scgi_temp_path " . self::fwd($d) . "/temp/scgi;\n"
            . "  server {\n    listen 127.0.0.1:" . $this->port . ";\n    server_name localhost;\n    root " . self::fwd($this->core) . ";\n    index index.php;\n"
            . $extra
            . "    location / { try_files \$uri \$uri/ /index.php?\$args; }\n"
            . "    location ~ \\.php\$ {\n"
            . "      include " . (is_file($params) ? self::fwd($params) : self::fwd($d) . '/conf/fastcgi_params') . ";\n"
            . "      fastcgi_param SCRIPT_FILENAME \$document_root\$fastcgi_script_name;\n      fastcgi_param REDIRECT_STATUS 200;\n"
            . "      fastcgi_pass 127.0.0.1:" . $cgiPort . ";\n      fastcgi_read_timeout 120s;\n    }\n  }\n}\n";
        if (!is_file($params)) {
            file_put_contents($d . '/conf/fastcgi_params', "fastcgi_param QUERY_STRING \$query_string;\nfastcgi_param REQUEST_METHOD \$request_method;\nfastcgi_param CONTENT_TYPE \$content_type;\nfastcgi_param CONTENT_LENGTH \$content_length;\nfastcgi_param SCRIPT_NAME \$fastcgi_script_name;\nfastcgi_param REQUEST_URI \$request_uri;\nfastcgi_param DOCUMENT_URI \$document_uri;\nfastcgi_param DOCUMENT_ROOT \$document_root;\nfastcgi_param SERVER_PROTOCOL \$server_protocol;\nfastcgi_param REMOTE_ADDR \$remote_addr;\nfastcgi_param REMOTE_PORT \$remote_port;\nfastcgi_param SERVER_ADDR \$server_addr;\nfastcgi_param SERVER_PORT \$server_port;\nfastcgi_param SERVER_NAME \$server_name;\nfastcgi_param HTTPS \$https if_not_empty;\n");
        }
        file_put_contents($d . '/conf/nginx.conf', $conf);
        $env = array_merge($this->env, ['PHP_FCGI_MAX_REQUESTS' => '100000', 'PHP_FCGI_CHILDREN' => '0']);
        $this->cgi = proc_open([$cgi, '-b', '127.0.0.1:' . $cgiPort, '-d', 'display_errors=0', '-d', 'error_log=' . $this->dir . '/php-error.log'],
            [0 => ['pipe', 'r'], 1 => ['file', $d . '/logs/php.log', 'a'], 2 => ['file', $d . '/logs/php.log', 'a']], $pp, $this->core, $env);
        $this->proc = proc_open([$nginx, '-p', $d . '/', '-c', $d . '/conf/nginx.conf'],
            [0 => ['pipe', 'r'], 1 => ['file', $d . '/logs/out.log', 'a'], 2 => ['file', $d . '/logs/out.log', 'a']], $np);
        if (!Ready::http($this->port, '/robots.txt', 100, 200)) {
            throw new RuntimeException('WordPress behind nginx did not start: ' . @file_get_contents($d . '/logs/out.log') . @file_get_contents($d . '/logs/error.log') . @file_get_contents($d . '/logs/php.log') . @file_get_contents($this->dir . '/php-error.log'));
        }
    }

    private function start(): void
    {
        if (($this->server['kind'] ?? 'php') === 'nginx') {
            $this->startNginx();
            return;
        }
        $cmd = [PHP_BINARY, '-S', '127.0.0.1:' . $this->port, '-d', 'display_errors=0', '-d', 'error_log=' . $this->dir . '/php-error.log', '-t', $this->core, $this->core . '/wp-router.php'];
        $log = $this->dir . '/server.log';
        $this->proc = proc_open($cmd, [0 => ['pipe', 'r'], 1 => ['file', $log, 'a'], 2 => ['file', $log, 'a']], $pipes, $this->core, $this->env);
        if (!is_resource($this->proc)) {
            throw new RuntimeException('cannot start php -S');
        }
        if (!Ready::http($this->port, '/robots.txt', 100, 200)) {
            throw new RuntimeException('WordPress did not start: ' . @file_get_contents($this->dir . '/server.log') . @file_get_contents($this->dir . '/php-error.log'));
        }
    }

    /** @return list<array<string,mixed>> decision-log records */
    public function log(): array
    {
        return PowLog::readDay($this->logDir);
    }

    /** @return list<array<string,mixed>> */
    public function logWhy(string $why): array
    {
        return array_values(array_filter($this->log(), static fn($r) => ($r['why'] ?? '') === $why));
    }

    /** A static file in the WordPress root (served as-is by php -S / nginx): test pages for a real browser. */
    public function writeCoreFile(string $name, string $content): string
    {
        file_put_contents($this->core . '/' . $name, $content);
        return '/' . $name;
    }

    /** Lines the test mu-plugin recorded (check_password, search-query:<s>). @return list<string> */
    public function spy(): array
    {
        return array_values(array_filter(array_map('trim', @file($this->dir . '/spy.log') ?: [])));
    }

    public function spyReset(): void
    {
        @file_put_contents($this->dir . '/spy.log', '');
    }

    public function spyCount(string $prefix): int
    {
        return count(array_filter($this->spy(), static fn(string $l): bool => strpos($l, $prefix) === 0));
    }

    public function debugLog(): string
    {
        return (string)@file_get_contents($this->dir . '/debug.log') . (string)@file_get_contents($this->dir . '/php-error.log');
    }

    public function stop(): void
    {
        if (is_resource($this->cgi)) {
            $st = proc_get_status($this->cgi);
            if (!empty($st['pid']) && DIRECTORY_SEPARATOR === '\\') {
                @exec('taskkill /F /T /PID ' . (int)$st['pid'] . ' >NUL 2>&1');
            }
            @proc_terminate($this->cgi);
            @proc_close($this->cgi);
            $this->cgi = null;
        }
        if (is_resource($this->proc)) {
            $st = proc_get_status($this->proc);
            if (!empty($st['pid']) && DIRECTORY_SEPARATOR === '\\') {
                @exec('taskkill /F /T /PID ' . (int)$st['pid'] . ' >NUL 2>&1');
            }
            @proc_terminate($this->proc);
            @proc_close($this->proc);
            $this->proc = null;
        }
    }

    public function destroy(): void
    {
        $this->stop();
        try {
            $db = WpEnv::db();
            $db->query('DROP DATABASE IF EXISTS `' . $this->db . '`');
            $db->close();
        } catch (Throwable $e) {
            // best effort
        }
        usleep(200000);
        WpEnv::rrm($this->dir);
    }

    public function __destruct()
    {
        $this->destroy();
    }
}
