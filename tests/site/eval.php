<?php
/** CLI: load the (installed) WordPress with PoW Shield and evaluate a PHP file; its return value is printed as JSON. */
require __DIR__ . '/wp-load.php';
$ret = (static function () {
    return require (string)getenv('WPT_EVAL');
})();
echo '<<<JSON' . json_encode($ret) . 'JSON>>>';
