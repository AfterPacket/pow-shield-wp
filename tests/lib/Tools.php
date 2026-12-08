<?php
declare(strict_types=1);

final class Tools
{
    public static function node(): ?string
    {
        $out = [];
        @exec((DIRECTORY_SEPARATOR === '\\' ? 'where node 2>NUL' : 'command -v node 2>/dev/null'), $out);
        return $out[0] ?? null;
    }

    /** Solve with the real browser solver (solver.js) under Node; falls back to the PHP reference solver. @return array{0:int,1:float,2:string} */
    public static function solve(string $token, int $bits): array
    {
        $node = self::node();
        $t0 = microtime(true);
        if ($node === null) {
            return [Solver::solve($token, $bits), (microtime(true) - $t0) * 1000, 'php'];
        }
        $out = [];
        exec('"' . $node . '" ' . escapeshellarg(__DIR__ . '/../js/solve-cli.js') . ' ' . escapeshellarg($token) . ' ' . $bits . ' 2>&1', $out);
        $j = json_decode(implode('', $out), true);
        if (!is_array($j)) {
            throw new RuntimeException('solver failed: ' . implode("\n", $out));
        }
        return [(int)$j['counter'], (float)$j['ms'], 'node'];
    }

    /** A real bash (on Windows: Git Bash, never the WSL launcher). */
    public static function bash(): ?string
    {
        foreach (['C:\\Program Files\\Git\\bin\\bash.exe', 'C:\\Program Files\\Git\\usr\\bin\\bash.exe', '/bin/bash', '/usr/bin/bash'] as $c) {
            if (is_file($c)) {
                return $c;
            }
        }
        $out = [];
        @exec((DIRECTORY_SEPARATOR === '\\' ? 'where bash 2>NUL' : 'command -v bash 2>/dev/null'), $out);
        foreach ($out as $o) {
            if (stripos($o, 'system32') === false) {
                return $o;
            }
        }
        return null;
    }

    public static function nodeRate(): ?int
    {
        $node = self::node();
        if ($node === null) {
            return null;
        }
        $out = [];
        exec('"' . $node . '" ' . escapeshellarg(__DIR__ . '/../js/solve-cli.js') . ' --bench 3000000 2>&1', $out);
        $j = json_decode(implode('', $out), true);
        return is_array($j) ? (int)$j['rate'] : null;
    }
}
